//! The JSON functions and table-valued functions of json.c (SQLite 3.54.1), ported over
//! SQLite's own internal form, JSONB: the JSON5 text parser (`jsonTranslateTextToBlob`), the
//! canonical and pretty renderers, JSONB validation, path lookups with in-place edits
//! (insert / replace / set / remove / array_insert), RFC 7396 merge patches, the aggregates
//! `json_group_array` / `json_group_object` and the rows of `json_each` / `json_tree`.
//! Values carry SQLite's `JSON` subtype through [`Engine::subtype`].

use super::value::{V, atof, atoi64};
use super::{Engine, SrcRow, runtime};
use crate::Error;
use std::rc::Rc;

const JSONB_NULL: u8 = 0;
const JSONB_TRUE: u8 = 1;
const JSONB_FALSE: u8 = 2;
const JSONB_INT: u8 = 3;
const JSONB_INT5: u8 = 4;
const JSONB_FLOAT: u8 = 5;
const JSONB_FLOAT5: u8 = 6;
const JSONB_TEXT: u8 = 7;
const JSONB_TEXTJ: u8 = 8;
const JSONB_TEXT5: u8 = 9;
const JSONB_TEXTRAW: u8 = 10;
const JSONB_ARRAY: u8 = 11;
const JSONB_OBJECT: u8 = 12;

const JSONB_TYPE: [&str; 17] = [
    "null", "true", "false", "integer", "integer", "real", "real", "text", "text", "text", "text",
    "array", "object", "", "", "", "",
];

/// Where json_each/json_tree rows keep the subtype of their `value` column (after the ten
/// declared columns).
pub const EACH_SUBTYPE_SLOT: usize = 10;

/// `JSON_SUBTYPE`.
pub const JSON_SUBTYPE: u8 = 74;
const JSON_MAX_DEPTH: u32 = 1000;
const JSON_INVALID_CHAR: u32 = 0x99999;

const LOOKUP_ERROR: u32 = 0xffff_ffff;
const LOOKUP_NOTFOUND: u32 = 0xffff_fffe;
const LOOKUP_NOTARRAY: u32 = 0xffff_fffd;
const LOOKUP_TOODEEP: u32 = 0xffff_fffc;
const LOOKUP_PATHERROR: u32 = 0xffff_fffb;

fn lookup_is_error(x: u32) -> bool {
    x >= LOOKUP_PATHERROR
}

const JEDIT_DEL: u8 = 1;
const JEDIT_REPL: u8 = 2;
const JEDIT_INS: u8 = 3;
const JEDIT_SET: u8 = 4;
const JEDIT_AINS: u8 = 5;

fn is_space(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | b'\r' | b' ')
}

/// `jsonIsOk`: bytes that need no escaping in a JSON string.
fn is_ok(c: u8) -> bool {
    !(c < 0x20 || c == b'"' || c == b'\'' || c == b'\\')
}

fn ctype(c: u8) -> u8 {
    match c {
        b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ' => 0x01,
        b'$' | b'_' => 0x40,
        b'0'..=b'9' => 0x0c,
        b'A'..=b'F' => 0x0a,
        b'G'..=b'Z' => 0x02,
        b'a'..=b'f' => 0x2a,
        b'g'..=b'z' => 0x22,
        0x80..=0xff => 0x40,
        _ => 0,
    }
}

fn is_alnum(c: u8) -> bool {
    ctype(c) & 0x06 != 0
}

fn is_alpha(c: u8) -> bool {
    ctype(c) & 0x02 != 0
}

fn json_id1(c: u8) -> bool {
    ctype(c) & 0x42 != 0
}

fn json_id2(c: u8) -> bool {
    ctype(c) & 0x46 != 0
}

fn hex_to_int(h: u8) -> u8 {
    let h = u32::from(h) + 9 * (1 & (u32::from(h) >> 6));
    (h & 0xf) as u8
}

/// `sqlite3Utf8ReadLimited`.
fn utf8_read_limited(z: &[u8], n: usize) -> (u32, usize) {
    let mut c = u32::from(z.first().copied().unwrap_or(0));
    let mut i = 1;
    if c >= 0xc0 {
        c = UTF8_TRANS1
            .get((c - 0xc0) as usize)
            .copied()
            .map(u32::from)
            .unwrap_or(0);
        let n = n.min(4);
        while i < n && z.get(i).is_some_and(|b| b & 0xc0 == 0x80) {
            c = (c << 6) + u32::from(z.get(i).copied().unwrap_or(0) & 0x3f);
            i += 1;
        }
    }
    (c, i)
}

const UTF8_TRANS1: [u8; 64] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00, 0x01, 0x02, 0x03, 0x00, 0x01, 0x00, 0x00,
];

/// A text being built (`JsonString`), with its error state.
#[derive(Default, Clone)]
struct JStr {
    buf: Vec<u8>,
    malformed: bool,
    too_deep: bool,
    /// `JSTRING_ERR`: an error was already reported (the message).
    err: Option<String>,
}

impl JStr {
    fn failed(&self) -> bool {
        self.malformed || self.too_deep || self.err.is_some()
    }

    fn raw(&mut self, z: &[u8]) {
        if !self.failed() {
            self.buf.extend_from_slice(z);
        }
    }

    fn ch(&mut self, c: u8) {
        if !self.failed() {
            self.buf.push(c);
        }
    }

    fn trim_one(&mut self) {
        if !self.failed() {
            self.buf.pop();
        }
    }

    fn separator(&mut self) {
        match self.buf.last() {
            None | Some(b'[') | Some(b'{') => {}
            _ => self.ch(b','),
        }
    }

    fn too_deep(&mut self) {
        self.too_deep = true;
        self.err = Some("JSON nested too deep".into());
        self.buf.clear();
    }

    fn control_char(&mut self, c: u8) {
        let special = match c {
            0x08 => Some(b'b'),
            0x09 => Some(b't'),
            0x0a => Some(b'n'),
            0x0c => Some(b'f'),
            0x0d => Some(b'r'),
            _ => None,
        };
        match special {
            Some(s) => self.raw(&[b'\\', s]),
            None => {
                const H: &[u8; 16] = b"0123456789abcdef";
                self.raw(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    H.get(usize::from(c >> 4)).copied().unwrap_or(b'0'),
                    H.get(usize::from(c & 0xf)).copied().unwrap_or(b'0'),
                ]);
            }
        }
    }

    /// `jsonAppendString`.
    fn string(&mut self, z: &[u8]) {
        if self.failed() {
            return;
        }
        self.buf.push(b'"');
        for &c in z {
            if is_ok(c) {
                self.buf.push(c);
            } else if c == b'"' || c == b'\\' {
                self.buf.push(b'\\');
                self.buf.push(c);
            } else if c == b'\'' {
                self.buf.push(c);
            } else {
                self.control_char(c);
            }
        }
        self.buf.push(b'"');
    }

    /// The result of `jsonReturnString`.
    fn finish(self) -> Result<Vec<u8>, Error> {
        if let Some(e) = self.err {
            return Err(runtime(e));
        }
        if self.malformed {
            return Err(runtime("malformed JSON"));
        }
        super::func::check_size(self.buf.len())?;
        Ok(self.buf)
    }
}

/// A parsed JSON value (`JsonParse`): the JSONB blob, and the text it came from.
#[derive(Default, Clone)]
struct Parse {
    blob: Vec<u8>,
    /// The JSON text (no terminator: reads past the end are 0).
    json: Vec<u8>,
    i_err: u32,
    i_depth: u32,
    has_nonstd: bool,
    e_edit: u8,
    delta: i64,
    ins: Vec<u8>,
    i_label: u32,
    /// Built from JSON text (`zJson!=0`) rather than a JSONB blob.
    from_text: bool,
}

impl Parse {
    fn zj(&self, i: u32) -> u8 {
        self.json.get(i as usize).copied().unwrap_or(0)
    }

    fn b(&self, i: u32) -> u8 {
        self.blob.get(i as usize).copied().unwrap_or(0)
    }

    fn n_blob(&self) -> u32 {
        self.blob.len() as u32
    }

    /// `jsonBlobAppendNode`.
    fn append_node(&mut self, e_type: u8, sz: u64, payload: Option<&[u8]>) {
        if sz <= 11 {
            self.blob.push(e_type | ((sz as u8) << 4));
        } else if sz <= 0xff {
            self.blob.push(e_type | 0xc0);
            self.blob.push(sz as u8);
        } else if sz <= 0xffff {
            self.blob.push(e_type | 0xd0);
            self.blob.push((sz >> 8) as u8);
            self.blob.push(sz as u8);
        } else {
            self.blob.push(e_type | 0xe0);
            self.blob.push((sz >> 24) as u8);
            self.blob.push((sz >> 16) as u8);
            self.blob.push((sz >> 8) as u8);
            self.blob.push(sz as u8);
        }
        if let Some(p) = payload {
            self.blob.extend_from_slice(p);
        }
    }

    /// `jsonBlobChangePayloadSize`: the change in header size.
    fn change_payload_size(&mut self, i: u32, sz: u32) -> i64 {
        let iu = i as usize;
        let sz_type = self.b(i) >> 4;
        let n_extra: i64 = match sz_type {
            0..=11 => 0,
            12 => 1,
            13 => 2,
            14 => 4,
            _ => 8,
        };
        let n_needed: i64 = if sz <= 11 {
            0
        } else if sz <= 0xff {
            1
        } else if sz <= 0xffff {
            2
        } else {
            4
        };
        let delta = n_needed - n_extra;
        if delta > 0 {
            for _ in 0..delta {
                self.blob.insert(iu + 1, 0);
            }
        } else if delta < 0 {
            let end = (iu + 1 + (-delta) as usize).min(self.blob.len());
            self.blob.drain(iu + 1..end);
        }
        let t = self.b(i) & 0x0f;
        let set = |blob: &mut Vec<u8>, k: usize, v: u8| {
            if let Some(x) = blob.get_mut(k) {
                *x = v;
            }
        };
        match n_needed {
            0 => set(&mut self.blob, iu, t | ((sz as u8) << 4)),
            1 => {
                set(&mut self.blob, iu, t | 0xc0);
                set(&mut self.blob, iu + 1, sz as u8);
            }
            2 => {
                set(&mut self.blob, iu, t | 0xd0);
                set(&mut self.blob, iu + 1, (sz >> 8) as u8);
                set(&mut self.blob, iu + 2, sz as u8);
            }
            _ => {
                set(&mut self.blob, iu, t | 0xe0);
                set(&mut self.blob, iu + 1, (sz >> 24) as u8);
                set(&mut self.blob, iu + 2, (sz >> 16) as u8);
                set(&mut self.blob, iu + 3, (sz >> 8) as u8);
                set(&mut self.blob, iu + 4, sz as u8);
            }
        }
        delta
    }

    /// `jsonbPayloadSize`: (header size, payload size); header 0 when malformed.
    fn payload_size(&self, i: u32) -> (u32, u32) {
        let nb = i64::from(self.n_blob());
        if i64::from(i) >= nb {
            return (0, 0);
        }
        let x = self.b(i) >> 4;
        let (sz, n): (u32, u32) = if x <= 11 {
            (u32::from(x), 1)
        } else if x == 12 {
            if i64::from(i) + 1 >= nb {
                return (0, 0);
            }
            (u32::from(self.b(i + 1)), 2)
        } else if x == 13 {
            if i64::from(i) + 2 >= nb {
                return (0, 0);
            }
            (
                (u32::from(self.b(i + 1)) << 8) + u32::from(self.b(i + 2)),
                3,
            )
        } else if x == 14 {
            if i64::from(i) + 4 >= nb {
                return (0, 0);
            }
            (
                (u32::from(self.b(i + 1)) << 24)
                    + (u32::from(self.b(i + 2)) << 16)
                    + (u32::from(self.b(i + 3)) << 8)
                    + u32::from(self.b(i + 4)),
                5,
            )
        } else {
            if i64::from(i) + 8 >= nb
                || self.b(i + 1) != 0
                || self.b(i + 2) != 0
                || self.b(i + 3) != 0
                || self.b(i + 4) != 0
            {
                return (0, 0);
            }
            (
                (u32::from(self.b(i + 5)) << 24)
                    + (u32::from(self.b(i + 6)) << 16)
                    + (u32::from(self.b(i + 7)) << 8)
                    + u32::from(self.b(i + 8)),
                9,
            )
        };
        let end = i64::from(i) + i64::from(sz) + i64::from(n);
        if end > nb && end > nb - self.delta {
            return (0, 0);
        }
        (n, sz)
    }

    fn slice(&self, from: u32, len: u32) -> &[u8] {
        let a = from as usize;
        self.blob.get(a..a + len as usize).unwrap_or_default()
    }

    /// `jsonBlobEdit`.
    fn edit(&mut self, i_del: u32, n_del: u32, ins: Option<&[u8]>, n_ins: u32) {
        let d = i64::from(n_ins) - i64::from(n_del);
        if (-8..0).contains(&d)
            && let Some(a) = ins
            && blob_overwrite(&mut self.blob, i_del as usize, a, (-d) as u32)
        {
            return;
        }
        let a = i_del as usize;
        let b = (i_del + n_del) as usize;
        let b = b.min(self.blob.len());
        let repl: Vec<u8> = match ins {
            Some(x) => x.get(..n_ins as usize).unwrap_or(x).to_vec(),
            None => vec![0; n_ins as usize],
        };
        self.blob.splice(a.min(b)..b, repl);
        if d != 0 {
            self.delta += d;
        }
    }

    /// `jsonAfterEditSizeAdjust`.
    fn after_edit_size_adjust(&mut self, root: u32) {
        let saved = self.delta;
        self.delta = 0;
        // The payload size as written (the blob may be shorter or longer by delta).
        let (_, sz) = {
            let x = self.b(root) >> 4;
            let sz: u32 = match x {
                0..=11 => u32::from(x),
                12 => u32::from(self.b(root + 1)),
                13 => (u32::from(self.b(root + 1)) << 8) + u32::from(self.b(root + 2)),
                14 => {
                    (u32::from(self.b(root + 1)) << 24)
                        + (u32::from(self.b(root + 2)) << 16)
                        + (u32::from(self.b(root + 3)) << 8)
                        + u32::from(self.b(root + 4))
                }
                _ => {
                    (u32::from(self.b(root + 5)) << 24)
                        + (u32::from(self.b(root + 6)) << 16)
                        + (u32::from(self.b(root + 7)) << 8)
                        + u32::from(self.b(root + 8))
                }
            };
            (0, sz)
        };
        self.delta = saved;
        let new_sz = (i64::from(sz) + self.delta) as u32;
        let d = self.change_payload_size(root, new_sz);
        self.delta += d;
    }
}

/// `jsonBlobOverwrite`.
fn blob_overwrite(out: &mut [u8], at: usize, ins: &[u8], d: u32) -> bool {
    const A_TYPE: [u8; 8] = [0xc0, 0xd0, 0, 0xe0, 0, 0, 0, 0xf0];
    let n_ins = ins.len() as u32;
    let first = ins.first().copied().unwrap_or(0);
    if first & 0x0f <= 2 {
        return false;
    }
    let (mut i, sz_hdr): (u32, u32) = match first >> 4 {
        12 => {
            if (1u32 << d) & 0x8a == 0 {
                return false;
            }
            (d + 2, 2)
        }
        13 => {
            if d != 2 && d != 6 {
                return false;
            }
            (d + 3, 3)
        }
        14 => {
            if d != 4 {
                return false;
            }
            (9, 5)
        }
        15 => return false,
        _ => {
            if (1u32 << d) & 0x116 == 0 {
                return false;
            }
            (d + 1, 1)
        }
    };
    let Some(t) = A_TYPE.get((i - 2) as usize).copied() else {
        return false;
    };
    if let Some(x) = out.get_mut(at) {
        *x = (first & 0x0f) | t;
    }
    let payload = ins.get(sz_hdr as usize..).unwrap_or_default();
    for (k, &c) in payload.iter().enumerate() {
        if let Some(x) = out.get_mut(at + i as usize + k) {
            *x = c;
        }
    }
    let mut sz = n_ins - sz_hdr;
    loop {
        i -= 1;
        if let Some(x) = out.get_mut(at + i as usize) {
            *x = sz as u8;
        }
        if i == 1 {
            break;
        }
        sz >>= 8;
    }
    true
}

fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn is_2hex(z: &[u8]) -> bool {
    z.first().copied().is_some_and(is_xdigit) && z.get(1).copied().is_some_and(is_xdigit)
}

fn is_4hex(z: &[u8]) -> bool {
    is_2hex(z) && is_2hex(z.get(2..).unwrap_or_default())
}

fn hex4(z: &[u8]) -> u32 {
    let g = |k: usize| u32::from(hex_to_int(z.get(k).copied().unwrap_or(0)));
    (g(0) << 12) + (g(1) << 8) + (g(2) << 4) + g(3)
}

/// `json5Whitespace`.
fn json5_whitespace(z: &[u8]) -> usize {
    let at = |k: usize| z.get(k).copied().unwrap_or(0);
    let mut n = 0usize;
    loop {
        match at(n) {
            0x09 | 0x0a | 0x0b | 0x0c | 0x0d | 0x20 => n += 1,
            b'/' => {
                if at(n + 1) == b'*' && at(n + 2) != 0 {
                    let mut j = n + 3;
                    loop {
                        if at(j) == b'/' && at(j - 1) == b'*' {
                            break;
                        }
                        if at(j) == 0 {
                            return n;
                        }
                        j += 1;
                    }
                    n = j + 1;
                } else if at(n + 1) == b'/' {
                    let mut j = n + 2;
                    loop {
                        let c = at(j);
                        if c == 0 {
                            break;
                        }
                        if c == b'\n' || c == b'\r' {
                            break;
                        }
                        if c == 0xe2
                            && at(j + 1) == 0x80
                            && (at(j + 2) == 0xa8 || at(j + 2) == 0xa9)
                        {
                            j += 2;
                            break;
                        }
                        j += 1;
                    }
                    n = j;
                    if at(n) != 0 {
                        n += 1;
                    }
                } else {
                    return n;
                }
            }
            0xc2 => {
                if at(n + 1) == 0xa0 {
                    n += 2;
                } else {
                    return n;
                }
            }
            0xe1 => {
                if at(n + 1) == 0x9a && at(n + 2) == 0x80 {
                    n += 3;
                } else {
                    return n;
                }
            }
            0xe2 => {
                if at(n + 1) == 0x80 {
                    let c = at(n + 2);
                    if c < 0x80 {
                        return n;
                    }
                    if c <= 0x8a || c == 0xa8 || c == 0xa9 || c == 0xaf {
                        n += 3;
                    } else {
                        return n;
                    }
                } else if at(n + 1) == 0x81 && at(n + 2) == 0x9f {
                    n += 3;
                } else {
                    return n;
                }
            }
            0xe3 => {
                if at(n + 1) == 0x80 && at(n + 2) == 0x80 {
                    n += 3;
                } else {
                    return n;
                }
            }
            0xef => {
                if at(n + 1) == 0xbb && at(n + 2) == 0xbf {
                    n += 3;
                } else {
                    return n;
                }
            }
            _ => return n,
        }
    }
}

fn strnicmp(z: &[u8], lit: &[u8]) -> bool {
    z.len() >= lit.len()
        && z.get(..lit.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(lit))
}

/// `jsonTranslateTextToBlob`: the index after the value, 0 at the end of input, or -1 (error,
/// `i_err` set), -2 `}`, -3 `]`, -4 `,`, -5 `:`.
fn translate_text_to_blob(p: &mut Parse, mut i: u32) -> i64 {
    loop {
        let c = p.zj(i);
        match c {
            b'{' => {
                let i_this = p.n_blob();
                p.append_node(
                    JSONB_OBJECT,
                    u64::from(p.json.len() as u32 - i.min(p.json.len() as u32)),
                    None,
                );
                p.i_depth += 1;
                if p.i_depth > JSON_MAX_DEPTH {
                    p.i_err = i;
                    return -1;
                }
                let i_start = p.n_blob();
                let mut j = i + 1;
                loop {
                    let i_blob = p.n_blob();
                    let mut x = translate_text_to_blob(p, j);
                    if x <= 0 {
                        if x == -2 {
                            j = p.i_err;
                            if p.n_blob() != i_start {
                                p.has_nonstd = true;
                            }
                            break;
                        }
                        j += json5_whitespace(p.json.get(j as usize..).unwrap_or_default()) as u32;
                        let mut op = JSONB_TEXT;
                        let is4 = |p: &Parse, k: u32, op: &mut u8| -> bool {
                            if p.zj(k) == b'u'
                                && is_4hex(p.json.get(k as usize + 1..).unwrap_or_default())
                            {
                                *op = JSONB_TEXTJ;
                                true
                            } else {
                                false
                            }
                        };
                        if json_id1(p.zj(j)) || (p.zj(j) == b'\\' && is4(p, j + 1, &mut op)) {
                            let mut k = j + 1;
                            loop {
                                let ok = (json_id2(p.zj(k))
                                    && json5_whitespace(
                                        p.json.get(k as usize..).unwrap_or_default(),
                                    ) == 0)
                                    || (p.zj(k) == b'\\' && is4(p, k + 1, &mut op));
                                if !ok {
                                    break;
                                }
                                k += 1;
                            }
                            let key = p
                                .json
                                .get(j as usize..k as usize)
                                .unwrap_or_default()
                                .to_vec();
                            p.append_node(op, u64::from(k - j), Some(&key));
                            p.has_nonstd = true;
                            x = i64::from(k);
                        } else {
                            if x != -1 {
                                p.i_err = j;
                            }
                            return -1;
                        }
                    }
                    let t = p.b(i_blob) & 0x0f;
                    if !(JSONB_TEXT..=JSONB_TEXTRAW).contains(&t) {
                        p.i_err = j;
                        return -1;
                    }
                    j = x as u32;
                    let mut goto_value = false;
                    if p.zj(j) == b':' {
                        j += 1;
                    } else {
                        if is_space(p.zj(j)) {
                            loop {
                                j += 1;
                                if !is_space(p.zj(j)) {
                                    break;
                                }
                            }
                            if p.zj(j) == b':' {
                                j += 1;
                                goto_value = true;
                            }
                        }
                        if !goto_value {
                            let x2 = translate_text_to_blob(p, j);
                            if x2 != -5 {
                                if x2 != -1 {
                                    p.i_err = j;
                                }
                                return -1;
                            }
                            j = p.i_err + 1;
                        }
                    }
                    let x3 = translate_text_to_blob(p, j);
                    if x3 <= 0 {
                        if x3 != -1 {
                            p.i_err = j;
                        }
                        return -1;
                    }
                    j = x3 as u32;
                    if p.zj(j) == b',' {
                        j += 1;
                        continue;
                    } else if p.zj(j) == b'}' {
                        break;
                    } else {
                        if is_space(p.zj(j)) {
                            j += 1;
                            while is_space(p.zj(j)) {
                                j += 1;
                            }
                            if p.zj(j) == b',' {
                                j += 1;
                                continue;
                            } else if p.zj(j) == b'}' {
                                break;
                            }
                        }
                        let x4 = translate_text_to_blob(p, j);
                        if x4 == -4 {
                            j = p.i_err + 1;
                            continue;
                        }
                        if x4 == -2 {
                            j = p.i_err;
                            break;
                        }
                    }
                    p.i_err = j;
                    return -1;
                }
                let n = p.n_blob() - i_start;
                p.change_payload_size(i_this, n);
                p.i_depth -= 1;
                return i64::from(j + 1);
            }
            b'[' => {
                let i_this = p.n_blob();
                p.append_node(
                    JSONB_ARRAY,
                    u64::from(p.json.len() as u32 - i.min(p.json.len() as u32)),
                    None,
                );
                let i_start = p.n_blob();
                p.i_depth += 1;
                if p.i_depth > JSON_MAX_DEPTH {
                    p.i_err = i;
                    return -1;
                }
                let mut j = i + 1;
                loop {
                    let x = translate_text_to_blob(p, j);
                    if x <= 0 {
                        if x == -3 {
                            j = p.i_err;
                            if p.n_blob() != i_start {
                                p.has_nonstd = true;
                            }
                            break;
                        }
                        if x != -1 {
                            p.i_err = j;
                        }
                        return -1;
                    }
                    j = x as u32;
                    if p.zj(j) == b',' {
                        j += 1;
                        continue;
                    } else if p.zj(j) == b']' {
                        break;
                    } else {
                        if is_space(p.zj(j)) {
                            j += 1;
                            while is_space(p.zj(j)) {
                                j += 1;
                            }
                            if p.zj(j) == b',' {
                                j += 1;
                                continue;
                            } else if p.zj(j) == b']' {
                                break;
                            }
                        }
                        let x2 = translate_text_to_blob(p, j);
                        if x2 == -4 {
                            j = p.i_err + 1;
                            continue;
                        }
                        if x2 == -3 {
                            j = p.i_err;
                            break;
                        }
                    }
                    p.i_err = j;
                    return -1;
                }
                let n = p.n_blob() - i_start;
                p.change_payload_size(i_this, n);
                p.i_depth -= 1;
                return i64::from(j + 1);
            }
            b'\'' | b'"' => {
                let mut opcode = JSONB_TEXT;
                if c == b'\'' {
                    p.has_nonstd = true;
                }
                let delim = c;
                let mut j = i + 1;
                loop {
                    if is_ok(p.zj(j)) {
                        if !is_ok(p.zj(j + 1)) {
                            j += 1;
                        } else if !is_ok(p.zj(j + 2)) {
                            j += 2;
                        } else {
                            j += 3;
                            continue;
                        }
                    }
                    let mut c = p.zj(j);
                    if c == delim {
                        break;
                    } else if c == b'\\' {
                        j += 1;
                        c = p.zj(j);
                        if matches!(c, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't')
                            || (c == b'u'
                                && is_4hex(p.json.get(j as usize + 1..).unwrap_or_default()))
                        {
                            if opcode == JSONB_TEXT {
                                opcode = JSONB_TEXTJ;
                            }
                        } else if c == b'\''
                            || c == b'v'
                            || c == b'\n'
                            || (c == b'0' && !p.zj(j + 1).is_ascii_digit())
                            || (c == 0xe2
                                && p.zj(j + 1) == 0x80
                                && (p.zj(j + 2) == 0xa8 || p.zj(j + 2) == 0xa9))
                            || (c == b'x'
                                && is_2hex(p.json.get(j as usize + 1..).unwrap_or_default()))
                        {
                            opcode = JSONB_TEXT5;
                            p.has_nonstd = true;
                        } else if c == b'\r' {
                            if p.zj(j + 1) == b'\n' {
                                j += 1;
                            }
                            opcode = JSONB_TEXT5;
                            p.has_nonstd = true;
                        } else {
                            p.i_err = j;
                            return -1;
                        }
                    } else if c <= 0x1f {
                        if c == 0 {
                            p.i_err = j;
                            return -1;
                        }
                        opcode = JSONB_TEXT5;
                        p.has_nonstd = true;
                    } else if c == b'"' {
                        opcode = JSONB_TEXT5;
                    }
                    j += 1;
                }
                let s = p
                    .json
                    .get(i as usize + 1..j as usize)
                    .unwrap_or_default()
                    .to_vec();
                p.append_node(opcode, u64::from(j - 1 - i), Some(&s));
                return i64::from(j + 1);
            }
            b't' => {
                if p.json
                    .get(i as usize..)
                    .is_some_and(|z| z.starts_with(b"true"))
                    && !is_alnum(p.zj(i + 4))
                {
                    p.blob.push(JSONB_TRUE);
                    return i64::from(i + 4);
                }
                p.i_err = i;
                return -1;
            }
            b'f' => {
                if p.json
                    .get(i as usize..)
                    .is_some_and(|z| z.starts_with(b"false"))
                    && !is_alnum(p.zj(i + 5))
                {
                    p.blob.push(JSONB_FALSE);
                    return i64::from(i + 5);
                }
                p.i_err = i;
                return -1;
            }
            b'+' | b'.' | b'-' | b'0'..=b'9' => return parse_number(p, i),
            b'}' => {
                p.i_err = i;
                return -2;
            }
            b']' => {
                p.i_err = i;
                return -3;
            }
            b',' => {
                p.i_err = i;
                return -4;
            }
            b':' => {
                p.i_err = i;
                return -5;
            }
            0 => return 0,
            0x09 | 0x0a | 0x0d | 0x20 => {
                i += 1;
                while is_space(p.zj(i)) {
                    i += 1;
                }
                continue;
            }
            0x0b | 0x0c | b'/' | 0xc2 | 0xe1 | 0xe2 | 0xe3 | 0xef => {
                let j = json5_whitespace(p.json.get(i as usize..).unwrap_or_default()) as u32;
                if j > 0 {
                    i += j;
                    p.has_nonstd = true;
                    continue;
                }
                p.i_err = i;
                return -1;
            }
            _ => {
                if c == b'n'
                    && p.json
                        .get(i as usize..)
                        .is_some_and(|z| z.starts_with(b"null"))
                    && !is_alnum(p.zj(i + 4))
                {
                    p.blob.push(JSONB_NULL);
                    return i64::from(i + 4);
                }
                const NAN_INF: [(u8, u8, &[u8], bool); 5] = [
                    (b'i', b'I', b"inf", true),
                    (b'i', b'I', b"infinity", true),
                    (b'n', b'N', b"NaN", false),
                    (b'q', b'Q', b"QNaN", false),
                    (b's', b'S', b"SNaN", false),
                ];
                for (c1, c2, m, is_float) in NAN_INF {
                    if c != c1 && c != c2 {
                        continue;
                    }
                    let nn = m.len() as u32;
                    if !strnicmp(p.json.get(i as usize..).unwrap_or_default(), m) {
                        continue;
                    }
                    if is_alnum(p.zj(i + nn)) {
                        continue;
                    }
                    if is_float {
                        p.append_node(JSONB_FLOAT, 5, Some(b"9e999"));
                    } else {
                        p.blob.push(JSONB_NULL);
                    }
                    p.has_nonstd = true;
                    return i64::from(i + nn);
                }
                p.i_err = i;
                return -1;
            }
        }
    }
}

/// The number cases of `jsonTranslateTextToBlob`.
fn parse_number(p: &mut Parse, mut i: u32) -> i64 {
    let mut t: u8;
    let mut seen_e = false;
    let c0 = p.zj(i);
    let j: u32;
    // Which label to start from: 0 parse_number, 2 parse_number_2, 3 finish (j set).
    let mut start2 = false;
    let mut finish_j: Option<u32> = None;
    if c0 == b'+' {
        p.has_nonstd = true;
        t = 0x00;
    } else if c0 == b'.' {
        if p.zj(i + 1).is_ascii_digit() {
            p.has_nonstd = true;
            t = 0x03;
            start2 = true;
        } else {
            p.i_err = i;
            return -1;
        }
    } else {
        t = 0x00;
    }
    if !start2 {
        let c = p.zj(i);
        if c <= b'0' {
            if c == b'0' {
                if (p.zj(i + 1) == b'x' || p.zj(i + 1) == b'X') && is_xdigit(p.zj(i + 2)) {
                    p.has_nonstd = true;
                    t = 0x01;
                    let mut k = i + 3;
                    while is_xdigit(p.zj(k)) {
                        k += 1;
                    }
                    finish_j = Some(k);
                } else if p.zj(i + 1).is_ascii_digit() {
                    p.i_err = i + 1;
                    return -1;
                }
            } else {
                if !p.zj(i + 1).is_ascii_digit() {
                    if (p.zj(i + 1) == b'I' || p.zj(i + 1) == b'i')
                        && strnicmp(p.json.get(i as usize + 1..).unwrap_or_default(), b"inf")
                    {
                        p.has_nonstd = true;
                        if p.zj(i) == b'-' {
                            p.append_node(JSONB_FLOAT, 6, Some(b"-9e999"));
                        } else {
                            p.append_node(JSONB_FLOAT, 5, Some(b"9e999"));
                        }
                        let tail =
                            if strnicmp(p.json.get(i as usize + 4..).unwrap_or_default(), b"inity")
                            {
                                9
                            } else {
                                4
                            };
                        return i64::from(i + tail);
                    }
                    if p.zj(i + 1) == b'.' {
                        p.has_nonstd = true;
                        t |= 0x01;
                    } else {
                        p.i_err = i;
                        return -1;
                    }
                } else if p.zj(i + 1) == b'0' {
                    if p.zj(i + 2).is_ascii_digit() {
                        p.i_err = i + 1;
                        return -1;
                    } else if (p.zj(i + 2) == b'x' || p.zj(i + 2) == b'X') && is_xdigit(p.zj(i + 3))
                    {
                        p.has_nonstd = true;
                        t |= 0x01;
                        let mut k = i + 4;
                        while is_xdigit(p.zj(k)) {
                            k += 1;
                        }
                        finish_j = Some(k);
                    }
                }
            }
        }
    }
    if let Some(k) = finish_j {
        j = k;
    } else {
        // parse_number_2
        let mut k = i + 1;
        loop {
            let c = p.zj(k);
            if c.is_ascii_digit() {
                k += 1;
                continue;
            }
            if c == b'.' {
                if t & 0x02 != 0 {
                    p.i_err = k;
                    return -1;
                }
                t |= 0x02;
                k += 1;
                continue;
            }
            if c == b'e' || c == b'E' {
                if p.zj(k - 1) < b'0' {
                    if p.zj(k - 1) == b'.' && k >= i + 2 && p.zj(k - 2).is_ascii_digit() {
                        p.has_nonstd = true;
                        t |= 0x01;
                    } else {
                        p.i_err = k;
                        return -1;
                    }
                }
                if seen_e {
                    p.i_err = k;
                    return -1;
                }
                t |= 0x02;
                seen_e = true;
                let mut c2 = p.zj(k + 1);
                if c2 == b'+' || c2 == b'-' {
                    k += 1;
                    c2 = p.zj(k + 1);
                }
                if !c2.is_ascii_digit() {
                    p.i_err = k;
                    return -1;
                }
                k += 1;
                continue;
            }
            break;
        }
        if p.zj(k - 1) < b'0' {
            if p.zj(k - 1) == b'.' && k >= i + 2 && p.zj(k - 2).is_ascii_digit() {
                p.has_nonstd = true;
                t |= 0x01;
            } else {
                p.i_err = k;
                return -1;
            }
        }
        j = k;
    }
    if p.zj(i) == b'+' {
        i += 1;
    }
    let s = p
        .json
        .get(i as usize..j as usize)
        .unwrap_or_default()
        .to_vec();
    p.append_node(JSONB_INT + t, u64::from(j - i), Some(&s));
    i64::from(j)
}

/// `jsonConvertTextToBlob`: false when malformed.
fn convert_text_to_blob(p: &mut Parse) -> bool {
    p.from_text = true;
    let i = translate_text_to_blob(p, 0);
    if i > 0 {
        let mut i = i as u32;
        while is_space(p.zj(i)) {
            i += 1;
        }
        if p.zj(i) != 0 {
            i += json5_whitespace(p.json.get(i as usize..).unwrap_or_default()) as u32;
            if p.zj(i) != 0 {
                p.blob.clear();
                return false;
            }
            p.has_nonstd = true;
        }
        return true;
    }
    p.blob.clear();
    false
}

/// `jsonbValidityCheck`: 0 when well-formed, else 1 + the offset of the first problem.
fn validity_check(p: &Parse, i: u32, i_end: u32, depth: u32) -> u32 {
    if depth > JSON_MAX_DEPTH {
        return i + 1;
    }
    let (n, sz) = p.payload_size(i);
    if n == 0 {
        return i + 1;
    }
    if i + n + sz != i_end {
        return i + 1;
    }
    let z = |k: u32| p.b(k);
    let x = z(i) & 0x0f;
    match x {
        JSONB_NULL | JSONB_TRUE | JSONB_FALSE => {
            if n + sz == 1 {
                0
            } else {
                i + 1
            }
        }
        JSONB_INT => {
            if sz < 1 {
                return i + 1;
            }
            let mut j = i + n;
            if z(j) == b'-' {
                j += 1;
                if sz < 2 {
                    return i + 1;
                }
            }
            let k = i + n + sz;
            while j < k {
                if z(j).is_ascii_digit() {
                    j += 1;
                } else {
                    return j + 1;
                }
            }
            0
        }
        JSONB_INT5 => {
            if sz < 3 {
                return i + 1;
            }
            let mut j = i + n;
            if z(j) == b'-' {
                if sz < 4 {
                    return i + 1;
                }
                j += 1;
            }
            if z(j) != b'0' {
                return i + 1;
            }
            if z(j + 1) != b'x' && z(j + 1) != b'X' {
                return j + 2;
            }
            j += 2;
            let k = i + n + sz;
            while j < k {
                if is_xdigit(z(j)) {
                    j += 1;
                } else {
                    return j + 1;
                }
            }
            0
        }
        JSONB_FLOAT | JSONB_FLOAT5 => {
            let mut seen = 0u8;
            if sz < 2 {
                return i + 1;
            }
            let mut j = i + n;
            let k = j + sz;
            if z(j) == b'-' {
                j += 1;
                if sz < 3 {
                    return i + 1;
                }
            }
            if z(j) == b'.' {
                if x == JSONB_FLOAT {
                    return j + 1;
                }
                if !z(j + 1).is_ascii_digit() {
                    return j + 1;
                }
                j += 2;
                seen = 1;
            } else if z(j) == b'0' && x == JSONB_FLOAT {
                if j + 3 > k {
                    return j + 1;
                }
                if z(j + 1) != b'.' && z(j + 1) != b'e' && z(j + 1) != b'E' {
                    return j + 1;
                }
                j += 1;
            }
            while j < k {
                let c = z(j);
                if c.is_ascii_digit() {
                    j += 1;
                    continue;
                }
                if c == b'.' {
                    if seen > 0 {
                        return j + 1;
                    }
                    if x == JSONB_FLOAT && (j == k - 1 || !z(j + 1).is_ascii_digit()) {
                        return j + 1;
                    }
                    seen = 1;
                    j += 1;
                    continue;
                }
                if c == b'e' || c == b'E' {
                    if seen == 2 {
                        return j + 1;
                    }
                    if j == k - 1 {
                        return j + 1;
                    }
                    if z(j + 1) == b'+' || z(j + 1) == b'-' {
                        j += 1;
                        if j == k - 1 {
                            return j + 1;
                        }
                    }
                    seen = 2;
                    j += 1;
                    continue;
                }
                return j + 1;
            }
            if seen == 0 {
                return i + 1;
            }
            0
        }
        JSONB_TEXT => {
            let mut j = i + n;
            let k = j + sz;
            while j < k {
                if !is_ok(z(j)) && z(j) != b'\'' {
                    return j + 1;
                }
                j += 1;
            }
            0
        }
        JSONB_TEXTJ | JSONB_TEXT5 => {
            let mut j = i + n;
            let k = j + sz;
            while j < k {
                let c = z(j);
                if !is_ok(c) && c != b'\'' {
                    if c == b'"' || c <= 0x1f {
                        if x == JSONB_TEXTJ {
                            return j + 1;
                        }
                    } else if c != b'\\' || j + 1 >= k {
                        return j + 1;
                    } else if b"\"\\/bfnrt".contains(&z(j + 1)) && z(j + 1) != 0 {
                        j += 1;
                    } else if z(j + 1) == b'u' {
                        if j + 5 >= k {
                            return j + 1;
                        }
                        if !is_4hex(p.blob.get(j as usize + 2..).unwrap_or_default()) {
                            return j + 1;
                        }
                        j += 1;
                    } else if x != JSONB_TEXT5 {
                        return j + 1;
                    } else {
                        let (cc, sz_c) = unescape_one_char(
                            p.blob.get(j as usize..k as usize).unwrap_or_default(),
                        );
                        if cc == JSON_INVALID_CHAR {
                            return j + 1;
                        }
                        j += sz_c as u32 - 1;
                    }
                }
                j += 1;
            }
            0
        }
        JSONB_TEXTRAW => 0,
        JSONB_ARRAY => {
            let mut j = i + n;
            let k = j + sz;
            while j < k {
                let (n2, sz2) = p.payload_size(j);
                if n2 == 0 {
                    return j + 1;
                }
                if j + n2 + sz2 > k {
                    return j + 1;
                }
                let sub = validity_check(p, j, j + n2 + sz2, depth + 1);
                if sub != 0 {
                    return sub;
                }
                j += n2 + sz2;
            }
            0
        }
        JSONB_OBJECT => {
            let mut cnt = 0u32;
            let mut j = i + n;
            let k = j + sz;
            while j < k {
                let (n2, sz2) = p.payload_size(j);
                if n2 == 0 {
                    return j + 1;
                }
                if j + n2 + sz2 > k {
                    return j + 1;
                }
                if cnt & 1 == 0 {
                    let x2 = z(j) & 0x0f;
                    if !(JSONB_TEXT..=JSONB_TEXTRAW).contains(&x2) {
                        return j + 1;
                    }
                }
                let sub = validity_check(p, j, j + n2 + sz2, depth + 1);
                if sub != 0 {
                    return sub;
                }
                cnt += 1;
                j += n2 + sz2;
            }
            if cnt & 1 != 0 {
                return j + 1;
            }
            0
        }
        _ => i + 1,
    }
}

/// `jsonBytesToBypass`.
fn bytes_to_bypass(z: &[u8]) -> usize {
    let n = z.len();
    let at = |k: usize| z.get(k).copied().unwrap_or(0);
    let mut i = 0;
    while i + 1 < n {
        if at(i) != b'\\' {
            return i;
        }
        if at(i + 1) == b'\n' {
            i += 2;
            continue;
        }
        if at(i + 1) == b'\r' {
            if i + 2 < n && at(i + 2) == b'\n' {
                i += 3;
            } else {
                i += 2;
            }
            continue;
        }
        if at(i + 1) == 0xe2
            && i + 3 < n
            && at(i + 2) == 0x80
            && (at(i + 3) == 0xa8 || at(i + 3) == 0xa9)
        {
            i += 4;
            continue;
        }
        break;
    }
    i
}

/// `jsonUnescapeOneChar`: (character, bytes consumed).
fn unescape_one_char(z: &[u8]) -> (u32, usize) {
    let n = z.len();
    let at = |k: usize| z.get(k).copied().unwrap_or(0);
    if n < 2 {
        return (JSON_INVALID_CHAR, n);
    }
    match at(1) {
        b'u' => {
            if n < 6 {
                return (JSON_INVALID_CHAR, n);
            }
            let v = hex4(z.get(2..).unwrap_or_default());
            if v & 0xfc00 == 0xd800 && n >= 12 && at(6) == b'\\' && at(7) == b'u' {
                let vlo = hex4(z.get(8..).unwrap_or_default());
                if vlo & 0xfc00 == 0xdc00 {
                    return (((v & 0x3ff) << 10) + (vlo & 0x3ff) + 0x10000, 12);
                }
            }
            (v, 6)
        }
        b'b' => (0x08, 2),
        b'f' => (0x0c, 2),
        b'n' => (0x0a, 2),
        b'r' => (0x0d, 2),
        b't' => (0x09, 2),
        b'v' => (0x0b, 2),
        b'0' => (
            if n > 2 && at(2).is_ascii_digit() {
                JSON_INVALID_CHAR
            } else {
                0
            },
            2,
        ),
        b'\'' | b'"' | b'/' | b'\\' => (u32::from(at(1)), 2),
        b'x' => {
            if n < 4 {
                return (JSON_INVALID_CHAR, n);
            }
            (
                (u32::from(hex_to_int(at(2))) << 4) | u32::from(hex_to_int(at(3))),
                4,
            )
        }
        0xe2 | b'\r' | b'\n' => {
            let skip = bytes_to_bypass(z);
            if skip == 0 {
                (JSON_INVALID_CHAR, n)
            } else if skip == n {
                (0, n)
            } else if at(skip) == b'\\' {
                let (c, k) = unescape_one_char(z.get(skip..).unwrap_or_default());
                (c, skip + k)
            } else {
                let (c, k) = utf8_read_limited(z.get(skip..).unwrap_or_default(), n - skip);
                (c, skip + k)
            }
        }
        _ => (JSON_INVALID_CHAR, 2),
    }
}

/// One character of a label for `jsonLabelCompareEscaped`.
fn label_char(z: &mut &[u8], raw: bool) -> u32 {
    if z.is_empty() {
        return 0;
    }
    let first = z.first().copied().unwrap_or(0);
    if raw || first != b'\\' {
        if first >= 0xc0 {
            let (c, k) = utf8_read_limited(z, z.len());
            *z = z.get(k..).unwrap_or_default();
            c
        } else {
            *z = z.get(1..).unwrap_or_default();
            u32::from(first)
        }
    } else {
        let (c, k) = unescape_one_char(z);
        *z = z.get(k..).unwrap_or_default();
        c
    }
}

/// `jsonLabelCompare`.
fn label_compare(l: &[u8], raw_l: bool, r: &[u8], raw_r: bool) -> bool {
    if raw_l && raw_r {
        return l == r;
    }
    let (mut l, mut r) = (l, r);
    loop {
        let cl = label_char(&mut l, raw_l);
        let cr = label_char(&mut r, raw_r);
        if cl != cr {
            return false;
        }
        if cl == 0 {
            return true;
        }
    }
}

/// `jsonbArrayCount`.
fn array_count(p: &Parse, root: u32) -> u32 {
    let (mut n, sz0) = p.payload_size(root);
    let end = root + n + sz0;
    let mut i = root + n;
    let mut k = 0;
    let mut sz;
    while n > 0 && i < end {
        (n, sz) = p.payload_size(i);
        i += sz + n;
        k += 1;
    }
    k
}

/// `jsonCreateEditSubstructure`.
fn create_edit_substructure(p: &mut Parse, tail: &[u8]) -> (u32, Parse) {
    let mut ins = Parse::default();
    if tail.is_empty() {
        ins.blob = p.ins.clone();
        return (0, ins);
    }
    ins.blob = vec![if tail.first() == Some(&b'.') {
        JSONB_OBJECT
    } else {
        JSONB_ARRAY
    }];
    ins.e_edit = p.e_edit;
    ins.ins = p.ins.clone();
    ins.i_depth = p.i_depth + 1;
    if ins.i_depth >= JSON_MAX_DEPTH {
        return (LOOKUP_TOODEEP, ins);
    }
    let rc = lookup_step(&mut ins, 0, tail, 0, b'$');
    p.i_depth = p.i_depth.saturating_sub(1);
    (rc, ins)
}

/// `jsonLookupStep`. `prev` is the path byte before `path` (`zPath[-1]`).
fn lookup_step(p: &mut Parse, mut root: u32, path: &[u8], label: u32, prev: u8) -> u32 {
    let pa = |k: usize| path.get(k).copied().unwrap_or(0);
    if pa(0) == 0 {
        if p.e_edit != 0 {
            let (n, sz) = p.payload_size(root);
            let mut sz = sz + n;
            if p.e_edit == JEDIT_DEL {
                if label > 0 {
                    sz += root - label;
                    root = label;
                }
                p.edit(root, sz, None, 0);
            } else if p.e_edit == JEDIT_INS {
            } else if p.e_edit == JEDIT_AINS {
                if prev != b']' {
                    return LOOKUP_NOTARRAY;
                }
                let ins = p.ins.clone();
                let ni = ins.len() as u32;
                p.edit(root, 0, Some(&ins), ni);
            } else {
                let ins = p.ins.clone();
                let ni = ins.len() as u32;
                p.edit(root, sz, Some(&ins), ni);
            }
        }
        p.i_label = label;
        return root;
    }
    if pa(0) == b'.' {
        let mut raw_key = true;
        let x = p.b(root);
        let path = path.get(1..).unwrap_or_default();
        let pa = |k: usize| path.get(k).copied().unwrap_or(0);
        let (key, i): (Vec<u8>, usize);
        if pa(0) == b'"' {
            let mut k = 1;
            while pa(k) != 0 && pa(k) != b'"' {
                if pa(k) == b'\\' && pa(k + 1) != 0 {
                    k += 1;
                }
                k += 1;
            }
            let nk = k - 1;
            key = path.get(1..1 + nk).unwrap_or_default().to_vec();
            if pa(k) != 0 {
                k += 1;
            } else {
                return LOOKUP_PATHERROR;
            }
            raw_key = !key.contains(&b'\\');
            i = k;
        } else {
            let mut k = 0;
            while pa(k) != 0 && pa(k) != b'.' && pa(k) != b'[' {
                k += 1;
            }
            if k == 0 {
                return LOOKUP_PATHERROR;
            }
            key = path.get(..k).unwrap_or_default().to_vec();
            i = k;
        }
        let rest = path.get(i..).unwrap_or_default();
        let prev_rest = if i > 0 { pa(i - 1) } else { b'.' };
        if x & 0x0f != JSONB_OBJECT {
            return LOOKUP_NOTFOUND;
        }
        let (n, sz) = p.payload_size(root);
        let mut j = root + n;
        let end = j + sz;
        while j < end {
            let x = p.b(j) & 0x0f;
            if !(JSONB_TEXT..=JSONB_TEXTRAW).contains(&x) {
                return LOOKUP_ERROR;
            }
            let (n, sz) = p.payload_size(j);
            if n == 0 {
                return LOOKUP_ERROR;
            }
            let k = j + n;
            if k + sz >= end {
                return LOOKUP_ERROR;
            }
            let raw_label = x == JSONB_TEXT || x == JSONB_TEXTRAW;
            if label_compare(&key, raw_key, p.slice(k, sz), raw_label) {
                let v = k + sz;
                if p.b(v) & 0x0f > JSONB_OBJECT {
                    return LOOKUP_ERROR;
                }
                let (n, sz) = p.payload_size(v);
                if n == 0 || v + n + sz > end {
                    return LOOKUP_ERROR;
                }
                p.i_depth += 1;
                if p.i_depth >= JSON_MAX_DEPTH {
                    return LOOKUP_TOODEEP;
                }
                let rc = lookup_step(p, v, rest, j, prev_rest);
                p.i_depth -= 1;
                if p.delta != 0 {
                    p.after_edit_size_adjust(root);
                }
                return rc;
            }
            j = k + sz;
            if p.b(j) & 0x0f > JSONB_OBJECT {
                return LOOKUP_ERROR;
            }
            let (n, sz) = p.payload_size(j);
            if n == 0 {
                return LOOKUP_ERROR;
            }
            j += n + sz;
        }
        if j > end {
            return LOOKUP_ERROR;
        }
        if p.e_edit >= JEDIT_INS {
            if p.e_edit == JEDIT_AINS && !rest.ends_with(b"]") {
                return LOOKUP_NOTARRAY;
            }
            let mut ix = Parse::default();
            ix.append_node(
                if raw_key { JSONB_TEXTRAW } else { JSONB_TEXT5 },
                key.len() as u64,
                None,
            );
            let (rc, v) = create_edit_substructure(p, rest);
            if !lookup_is_error(rc) {
                let mut ins = ix.blob.clone();
                ins.extend_from_slice(&key);
                ins.extend_from_slice(&v.blob);
                let ni = ins.len() as u32;
                p.edit(j, 0, Some(&ins), ni);
                if p.delta != 0 {
                    p.after_edit_size_adjust(root);
                }
            }
            return rc;
        }
    } else if pa(0) == b'[' {
        let mut kk: u64 = 0;
        let x = p.b(root) & 0x0f;
        if x != JSONB_ARRAY {
            return LOOKUP_NOTFOUND;
        }
        let (n, sz) = p.payload_size(root);
        let mut i = 1;
        while pa(i).is_ascii_digit() {
            if kk < 0xffff_ffff {
                kk = kk * 10 + u64::from(pa(i) - b'0');
            }
            i += 1;
        }
        if i < 2 || pa(i) != b']' {
            if pa(1) == b'#' {
                kk = u64::from(array_count(p, root));
                i = 2;
                if pa(2) == b'-' && pa(3).is_ascii_digit() {
                    let mut nn: u64 = 0;
                    i = 3;
                    loop {
                        if nn < 0xffff_ffff {
                            nn = nn * 10 + u64::from(pa(i) - b'0');
                        }
                        i += 1;
                        if !pa(i).is_ascii_digit() {
                            break;
                        }
                    }
                    if nn > kk {
                        return LOOKUP_NOTFOUND;
                    }
                    kk -= nn;
                }
                if pa(i) != b']' {
                    return LOOKUP_PATHERROR;
                }
            } else {
                return LOOKUP_PATHERROR;
            }
        }
        let rest = path.get(i + 1..).unwrap_or_default();
        let mut j = root + n;
        let end = j + sz;
        while j < end {
            if kk == 0 {
                p.i_depth += 1;
                if p.i_depth >= JSON_MAX_DEPTH {
                    return LOOKUP_TOODEEP;
                }
                let rc = lookup_step(p, j, rest, 0, b']');
                p.i_depth -= 1;
                if p.delta != 0 {
                    p.after_edit_size_adjust(root);
                }
                return rc;
            }
            kk -= 1;
            let (n, sz) = p.payload_size(j);
            if n == 0 {
                return LOOKUP_ERROR;
            }
            j += n + sz;
        }
        if j > end {
            return LOOKUP_ERROR;
        }
        if kk > 0 {
            return LOOKUP_NOTFOUND;
        }
        if p.e_edit >= JEDIT_INS {
            let (rc, v) = create_edit_substructure(p, rest);
            if !lookup_is_error(rc) {
                let nv = v.blob.len() as u32;
                p.edit(j, 0, Some(&v.blob), nv);
            }
            if p.delta != 0 {
                p.after_edit_size_adjust(root);
            }
            return rc;
        }
    } else {
        return LOOKUP_PATHERROR;
    }
    LOOKUP_NOTFOUND
}

/// `jsonTranslateBlobToText`.
fn blob_to_text(p: &mut Parse, i: u32, out: &mut JStr) -> u32 {
    let (n, sz) = p.payload_size(i);
    if n == 0 {
        out.malformed = true;
        return p.n_blob() + 1;
    }
    match p.b(i) & 0x0f {
        JSONB_NULL => {
            out.raw(b"null");
            return i + 1;
        }
        JSONB_TRUE => {
            out.raw(b"true");
            return i + 1;
        }
        JSONB_FALSE => {
            out.raw(b"false");
            return i + 1;
        }
        JSONB_INT | JSONB_FLOAT => {
            if sz == 0 {
                out.malformed = true;
            } else {
                let s = p.slice(i + n, sz).to_vec();
                out.raw(&s);
            }
        }
        JSONB_INT5 => {
            if sz == 0 {
                out.malformed = true;
            } else {
                let z = p.slice(i + n, sz).to_vec();
                let mut k = 2u32;
                let mut u: u64 = 0;
                let mut overflow = false;
                if z.first() == Some(&b'-') {
                    out.ch(b'-');
                    k += 1;
                } else if z.first() == Some(&b'+') {
                    k += 1;
                }
                while k < sz {
                    let c = z.get(k as usize).copied().unwrap_or(0);
                    if !is_xdigit(c) {
                        out.malformed = true;
                        break;
                    } else if u >> 60 != 0 {
                        overflow = true;
                    } else {
                        u = u * 16 + u64::from(hex_to_int(c));
                    }
                    k += 1;
                }
                if overflow {
                    out.raw(b"9.0e999");
                } else {
                    out.raw(u.to_string().as_bytes());
                }
            }
        }
        JSONB_FLOAT5 => {
            if sz == 0 {
                out.malformed = true;
            } else {
                let z = p.slice(i + n, sz).to_vec();
                let mut k = 0usize;
                let mut bad = false;
                if z.first() == Some(&b'-') {
                    out.ch(b'-');
                    if sz <= 1 {
                        bad = true;
                    }
                    k = 1;
                }
                if bad {
                    out.malformed = true;
                } else {
                    if z.get(k) == Some(&b'.') {
                        out.ch(b'0');
                    }
                    while k < sz as usize {
                        let c = z.get(k).copied().unwrap_or(0);
                        out.ch(c);
                        if c == b'.'
                            && (k + 1 == sz as usize
                                || !z.get(k + 1).copied().unwrap_or(0).is_ascii_digit())
                        {
                            out.ch(b'0');
                        }
                        k += 1;
                    }
                }
            }
        }
        JSONB_TEXT | JSONB_TEXTJ => {
            let s = p.slice(i + n, sz).to_vec();
            out.ch(b'"');
            out.raw(&s);
            out.ch(b'"');
        }
        JSONB_TEXT5 => {
            let all = p.slice(i + n, sz).to_vec();
            let mut z: &[u8] = &all;
            out.ch(b'"');
            while !z.is_empty() {
                let mut k = 0;
                while z.get(k).is_some_and(|&c| is_ok(c) || c == b'\'') {
                    k += 1;
                }
                if k > 0 {
                    out.raw(z.get(..k).unwrap_or_default());
                    if k >= z.len() {
                        break;
                    }
                    z = z.get(k..).unwrap_or_default();
                }
                let c0 = z.first().copied().unwrap_or(0);
                if c0 == b'"' {
                    out.raw(b"\\\"");
                    z = z.get(1..).unwrap_or_default();
                    continue;
                }
                if c0 <= 0x1f {
                    out.control_char(c0);
                    z = z.get(1..).unwrap_or_default();
                    continue;
                }
                if z.len() < 2 {
                    out.malformed = true;
                    break;
                }
                let mut skip2 = true;
                match z.get(1).copied().unwrap_or(0) {
                    b'\'' => out.ch(b'\''),
                    b'v' => out.raw(b"\\u000b"),
                    b'x' => {
                        if z.len() < 4 {
                            out.malformed = true;
                            z = z.get(z.len().min(2)..).unwrap_or_default();
                            skip2 = false;
                            z = &[];
                        } else {
                            out.raw(b"\\u00");
                            out.raw(z.get(2..4).unwrap_or_default());
                            z = z.get(2..).unwrap_or_default();
                        }
                    }
                    b'0' => out.raw(b"\\u0000"),
                    b'\r' => {
                        if z.len() > 2 && z.get(2) == Some(&b'\n') {
                            z = z.get(1..).unwrap_or_default();
                        }
                    }
                    b'\n' => {}
                    0xe2 => {
                        if z.len() < 4
                            || z.get(2) != Some(&0x80)
                            || (z.get(3) != Some(&0xa8) && z.get(3) != Some(&0xa9))
                        {
                            out.malformed = true;
                            skip2 = false;
                            z = &[];
                        } else {
                            z = z.get(2..).unwrap_or_default();
                        }
                    }
                    _ => out.raw(z.get(..2).unwrap_or_default()),
                }
                if skip2 {
                    z = z.get(2..).unwrap_or_default();
                }
            }
            out.ch(b'"');
        }
        JSONB_TEXTRAW => {
            let s = p.slice(i + n, sz).to_vec();
            out.string(&s);
        }
        JSONB_ARRAY => {
            out.ch(b'[');
            let mut j = i + n;
            let end = j + sz;
            p.i_depth += 1;
            if p.i_depth > JSON_MAX_DEPTH {
                out.too_deep();
            }
            while j < end && !out.failed() {
                j = blob_to_text(p, j, out);
                out.ch(b',');
            }
            p.i_depth -= 1;
            if j > end {
                out.malformed = true;
            }
            if sz > 0 {
                out.trim_one();
            }
            out.ch(b']');
        }
        JSONB_OBJECT => {
            let mut x = 0u32;
            out.ch(b'{');
            let mut j = i + n;
            let end = j + sz;
            p.i_depth += 1;
            if p.i_depth > JSON_MAX_DEPTH {
                out.too_deep();
            }
            while j < end && !out.failed() {
                j = blob_to_text(p, j, out);
                out.ch(if x & 1 != 0 { b',' } else { b':' });
                x += 1;
            }
            p.i_depth -= 1;
            if x & 1 != 0 || j > end {
                out.malformed = true;
            }
            if sz > 0 {
                out.trim_one();
            }
            out.ch(b'}');
        }
        _ => out.malformed = true,
    }
    i + n + sz
}

/// `jsonTranslateBlobToPrettyText`.
fn blob_to_pretty(p: &mut Parse, i: u32, out: &mut JStr, indent: &[u8], level: &mut u32) -> u32 {
    let (n, sz) = p.payload_size(i);
    if n == 0 {
        out.malformed = true;
        return p.n_blob() + 1;
    }
    let put_indent = |out: &mut JStr, level: u32| {
        for _ in 0..level {
            out.raw(indent);
        }
    };
    match p.b(i) & 0x0f {
        JSONB_ARRAY => {
            let mut j = i + n;
            let end = j + sz;
            out.ch(b'[');
            if j < end {
                out.ch(b'\n');
                *level += 1;
                if *level >= JSON_MAX_DEPTH {
                    out.too_deep();
                }
                while !out.failed() {
                    put_indent(out, *level);
                    j = blob_to_pretty(p, j, out, indent, level);
                    if j >= end {
                        if j > end {
                            out.malformed = true;
                        }
                        break;
                    }
                    out.raw(b",\n");
                }
                out.ch(b'\n');
                *level -= 1;
                put_indent(out, *level);
            }
            out.ch(b']');
            end
        }
        JSONB_OBJECT => {
            let mut j = i + n;
            let end = j + sz;
            out.ch(b'{');
            if j < end {
                out.ch(b'\n');
                *level += 1;
                if *level >= JSON_MAX_DEPTH {
                    out.too_deep();
                }
                p.i_depth = *level;
                while !out.failed() {
                    put_indent(out, *level);
                    j = blob_to_text(p, j, out);
                    if j > end {
                        out.malformed = true;
                        break;
                    }
                    out.raw(b": ");
                    j = blob_to_pretty(p, j, out, indent, level);
                    if j >= end {
                        break;
                    }
                    out.raw(b",\n");
                }
                out.ch(b'\n');
                *level -= 1;
                put_indent(out, *level);
            }
            out.ch(b'}');
            end
        }
        _ => blob_to_text(p, i, out),
    }
}

/// `jsonArgIsJsonb`.
fn arg_is_jsonb(v: &V) -> Option<Parse> {
    let V::Blob(b) = v else { return None };
    let mut p = Parse {
        blob: b.clone(),
        ..Parse::default()
    };
    let c = *b.first()?;
    if c & 0x0f > JSONB_OBJECT {
        return None;
    }
    let (n, sz) = p.payload_size(0);
    if n == 0 || (sz + n) as usize != b.len() {
        return None;
    }
    if !((c & 0x0f) > JSONB_FALSE || sz == 0) {
        return None;
    }
    if sz > 7
        || (c != 0x7b && c != 0x5b && !c.is_ascii_digit())
        || validity_check(&p, 0, p.n_blob(), 1) == 0
    {
        p.from_text = false;
        return Some(p);
    }
    None
}

/// `jsonParseFuncArg`: None for NULL; Err for malformed input (`malformed JSON`).
fn parse_func_arg(v: &V) -> Result<Option<Parse>, Error> {
    if v.is_null() {
        return Ok(None);
    }
    if let Some(p) = arg_is_jsonb(v) {
        return Ok(Some(p));
    }
    let text = v.as_text().unwrap_or_default();
    if text.is_empty() {
        return Err(runtime("malformed JSON"));
    }
    let mut p = Parse {
        json: text,
        ..Parse::default()
    };
    if !convert_text_to_blob(&mut p) {
        return Err(runtime("malformed JSON"));
    }
    Ok(Some(p))
}

/// A function's argument with the subtype it carried.
#[derive(Clone)]
pub struct Arg {
    pub v: V,
    pub subtype: u8,
}

/// `jsonAppendSqlValue`.
fn append_sql_value(out: &mut JStr, a: &Arg) {
    match &a.v {
        V::Null => out.raw(b"null"),
        V::Real(r) => {
            if let Ok(V::Text(t)) = super::func::printf(&[V::text("%!0.17g"), V::Real(*r)]) {
                out.raw(&t);
            }
        }
        V::Int(i) => out.raw(i.to_string().as_bytes()),
        V::Text(t) => {
            if a.subtype == JSON_SUBTYPE {
                out.raw(t);
            } else {
                out.string(t);
            }
        }
        V::Blob(_) => match arg_is_jsonb(&a.v) {
            Some(mut p) => {
                blob_to_text(&mut p, 0, out);
            }
            None => {
                if !out.failed() {
                    out.err = Some("JSON cannot hold BLOB values".into());
                    out.buf.clear();
                }
            }
        },
    }
}

/// `jsonFunctionArgToBlob`.
fn function_arg_to_blob(a: &Arg) -> Result<Parse, Error> {
    let mut p = Parse::default();
    match &a.v {
        V::Null => p.blob = vec![0],
        V::Blob(_) => match arg_is_jsonb(&a.v) {
            Some(x) => p = x,
            None => return Err(runtime("JSON cannot hold BLOB values")),
        },
        V::Text(t) => {
            if a.subtype == JSON_SUBTYPE {
                p.json = t.clone();
                if !convert_text_to_blob(&mut p) {
                    return Err(runtime("malformed JSON"));
                }
            } else {
                p.append_node(JSONB_TEXTRAW, t.len() as u64, Some(t));
            }
        }
        V::Real(r) => {
            let z = a.v.as_text().unwrap_or_default();
            if r.is_nan() {
                p.append_node(JSONB_NULL, 0, None);
            } else if z.first() == Some(&b'I') {
                p.append_node(JSONB_FLOAT, 5, Some(b"9e999"));
            } else if z.starts_with(b"-I") {
                p.append_node(JSONB_FLOAT, 6, Some(b"-9e999"));
            } else {
                p.append_node(JSONB_FLOAT, z.len() as u64, Some(&z));
            }
        }
        V::Int(i) => {
            let z = i.to_string().into_bytes();
            p.append_node(JSONB_INT, z.len() as u64, Some(&z));
        }
    }
    Ok(p)
}

/// `sqlite3_mprintf("%Q", zPath)`.
fn q(path: &[u8]) -> String {
    let mut b = vec![b'\''];
    for &c in path {
        if c == b'\'' {
            b.push(b'\'');
        }
        b.push(c);
    }
    b.push(b'\'');
    crate::text::from_go_bytes(&b).into_owned()
}

/// `jsonBadPathError`.
fn bad_path_error(path: &[u8], rc: u32) -> Error {
    runtime(match rc {
        LOOKUP_NOTARRAY => format!("not an array element: {}", q(path)),
        LOOKUP_ERROR => "malformed JSON".to_string(),
        LOOKUP_TOODEEP => "JSON path too deep".to_string(),
        _ => format!("bad JSON path: {}", q(path)),
    })
}

/// What a function returns: a value and its subtype.
type Out = (V, u8);

fn text_out(t: Vec<u8>) -> Out {
    (V::Text(t), JSON_SUBTYPE)
}

/// `jsonReturnStringAsBlob`.
fn string_as_blob(t: &[u8]) -> V {
    let mut p = Parse {
        json: t.to_vec(),
        ..Parse::default()
    };
    let _ = translate_text_to_blob(&mut p, 0);
    V::Blob(p.blob)
}

/// `jsonReturnString` for a function with the JSON_BLOB flag or not.
fn return_string(s: JStr, blob: bool) -> Result<Out, Error> {
    let t = s.finish()?;
    if blob {
        Ok((string_as_blob(&t), 0))
    } else {
        Ok((V::Text(t), 0))
    }
}

/// `jsonReturnParse`.
fn return_parse(p: &mut Parse, blob: bool) -> Result<Out, Error> {
    if blob {
        return Ok((V::Blob(p.blob.clone()), 0));
    }
    let mut s = JStr::default();
    p.delta = 0;
    blob_to_text(p, 0, &mut s);
    Ok(text_out(s.finish()?))
}

/// `jsonReturnFromBlob`: eMode 0 (by the function's flag), 1 text, 2 blob.
fn return_from_blob(p: &mut Parse, i: u32, e_mode: u8, fn_blob: bool) -> Result<V, Error> {
    let malformed = || Err(runtime("malformed JSON"));
    let (n, sz) = p.payload_size(i);
    if n == 0 {
        return malformed();
    }
    match p.b(i) & 0x0f {
        JSONB_NULL => {
            if sz != 0 {
                return malformed();
            }
            Ok(V::Null)
        }
        JSONB_TRUE => {
            if sz != 0 {
                return malformed();
            }
            Ok(V::Int(1))
        }
        JSONB_FALSE => {
            if sz != 0 {
                return malformed();
            }
            Ok(V::Int(0))
        }
        JSONB_INT | JSONB_INT5 => {
            if sz == 0 {
                return malformed();
            }
            let mut z = p.slice(i + n, sz).to_vec();
            let mut neg = false;
            if z.first() == Some(&b'-') {
                if sz < 2 {
                    return malformed();
                }
                z.remove(0);
                neg = true;
            }
            let end = z.iter().position(|&c| c == 0).unwrap_or(z.len());
            let zc = z.get(..end).unwrap_or_default();
            let (rc, ires) = dec_or_hex_to_i64(zc);
            match rc {
                0 => {
                    if ires < 0 {
                        let r = ires as u64 as f64;
                        Ok(V::Real(if neg { -r } else { r }))
                    } else {
                        Ok(V::Int(if neg { -ires } else { ires }))
                    }
                }
                3 if neg => Ok(V::Int(i64::MIN)),
                1 => malformed(),
                _ => {
                    let full = p.slice(i + n, sz).to_vec();
                    let (rc, r) = atof(&full);
                    if rc <= 0 {
                        return malformed();
                    }
                    Ok(V::Real(r))
                }
            }
        }
        JSONB_FLOAT | JSONB_FLOAT5 => {
            if sz == 0 {
                return malformed();
            }
            let z = p.slice(i + n, sz).to_vec();
            let (rc, r) = atof(&z);
            if rc <= 0 {
                return malformed();
            }
            Ok(V::Real(r))
        }
        JSONB_TEXT | JSONB_TEXTRAW => Ok(V::Text(p.slice(i + n, sz).to_vec())),
        JSONB_TEXT5 | JSONB_TEXTJ => {
            let z = p.slice(i + n, sz).to_vec();
            let mut out = Vec::with_capacity(z.len());
            let mut k = 0usize;
            while k < z.len() {
                let c = z.get(k).copied().unwrap_or(0);
                if c == b'\\' {
                    let (v, esc) = unescape_one_char(z.get(k..).unwrap_or_default());
                    if v <= 0x7f {
                        out.push(v as u8);
                    } else if v <= 0x7ff {
                        out.push((0xc0 | (v >> 6)) as u8);
                        out.push((0x80 | (v & 0x3f)) as u8);
                    } else if v < 0x10000 {
                        out.push((0xe0 | (v >> 12)) as u8);
                        out.push((0x80 | ((v >> 6) & 0x3f)) as u8);
                        out.push((0x80 | (v & 0x3f)) as u8);
                    } else if v == JSON_INVALID_CHAR {
                    } else {
                        out.push((0xf0 | (v >> 18)) as u8);
                        out.push((0x80 | ((v >> 12) & 0x3f)) as u8);
                        out.push((0x80 | ((v >> 6) & 0x3f)) as u8);
                        out.push((0x80 | (v & 0x3f)) as u8);
                    }
                    k += esc.max(1);
                } else {
                    out.push(c);
                    k += 1;
                }
            }
            // sqlite3_result_text with the length: a NUL produced by an escape ends the
            // C string readers see, but the value keeps its bytes.
            Ok(V::Text(out))
        }
        JSONB_ARRAY | JSONB_OBJECT => {
            let mode = if e_mode == 0 {
                if fn_blob { 2 } else { 1 }
            } else {
                e_mode
            };
            let whole = p.slice(i, sz + n).to_vec();
            if mode == 2 {
                Ok(V::Blob(whole))
            } else {
                let mut x = Parse {
                    blob: whole,
                    ..Parse::default()
                };
                let mut s = JStr::default();
                blob_to_text(&mut x, 0, &mut s);
                Ok(V::Text(s.finish()?))
            }
        }
        _ => malformed(),
    }
}

/// `sqlite3DecOrHexToI64`.
fn dec_or_hex_to_i64(z: &[u8]) -> (i32, i64) {
    let at = |k: usize| z.get(k).copied().unwrap_or(0);
    if at(0) == b'0' && (at(1) == b'x' || at(1) == b'X') {
        let mut u: u64 = 0;
        let mut i = 2;
        while at(i) == b'0' {
            i += 1;
        }
        let mut k = i;
        while is_xdigit(at(k)) {
            u = u
                .wrapping_mul(16)
                .wrapping_add(u64::from(hex_to_int(at(k))));
            k += 1;
        }
        if k - i > 16 {
            return (2, u as i64);
        }
        if at(k) != 0 {
            return (1, u as i64);
        }
        return (0, u as i64);
    }
    let mut n = z
        .iter()
        .take_while(|c| b"+- \n\t0123456789".contains(c))
        .count();
    if at(n) != 0 {
        n += 1;
    }
    let (rc, v) = atoi64(z.get(..n.min(z.len())).unwrap_or_default());
    (if rc < 0 { 0 } else { rc }, v)
}

fn path_text(a: &Arg) -> Option<Vec<u8>> {
    a.v.as_text().map(|t| {
        let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
        t.get(..end).map(<[u8]>::to_vec).unwrap_or_default()
    })
}

/// `jsonInsertIntoBlob` (json_insert/replace/set/array_insert and their jsonb forms).
fn insert_into_blob(args: &[Arg], e_edit: u8, blob: bool) -> Result<Out, Error> {
    let Some(first) = args.first() else {
        return Ok((V::Null, 0));
    };
    let Some(mut p) = parse_func_arg(&first.v)? else {
        return Ok((V::Null, 0));
    };
    let mut i = 1;
    while i + 1 < args.len() {
        let Some(pa) = args.get(i) else { break };
        if pa.v.is_null() {
            i += 2;
            continue;
        }
        let path = path_text(pa).unwrap_or_default();
        if path.first() != Some(&b'$') {
            return Err(bad_path_error(&path, 0));
        }
        let Some(val) = args.get(i + 1) else { break };
        let ax = function_arg_to_blob(val)?;
        let rc;
        if path.len() == 1 {
            if e_edit == JEDIT_REPL || e_edit == JEDIT_SET {
                let nb = p.n_blob();
                let nax = ax.blob.len() as u32;
                p.edit(0, nb, Some(&ax.blob), nax);
            }
            rc = 0;
        } else {
            p.e_edit = e_edit;
            p.ins = ax.blob;
            p.delta = 0;
            p.i_depth = 0;
            rc = lookup_step(&mut p, 0, path.get(1..).unwrap_or_default(), 0, b'$');
        }
        if rc != LOOKUP_NOTFOUND && lookup_is_error(rc) {
            return Err(bad_path_error(&path, rc));
        }
        i += 2;
    }
    p.e_edit = 0;
    return_parse(&mut p, blob)
}

fn odd_args(name: &str, n: usize) -> Result<(), Error> {
    if n.is_multiple_of(2) {
        return Err(runtime(format!(
            "json_{name}() needs an odd number of arguments"
        )));
    }
    Ok(())
}

/// The JSON scalar functions: (value, subtype), or None when `name` is not one of them.
pub fn scalar(name: &str, args: &[Arg]) -> Option<Result<Out, Error>> {
    let blob = name.starts_with("jsonb");
    let arg = |k: usize| args.get(k).map(|a| a.v.clone()).unwrap_or(V::Null);
    Some((|| -> Result<Out, Error> {
        match name {
            "json" | "jsonb" | "json_remove" | "jsonb_remove" => {
                let Some(mut p) = parse_func_arg(&arg(0))? else {
                    return Ok((V::Null, 0));
                };
                for a in args.iter().skip(1) {
                    let Some(path) = path_text(a) else {
                        return Ok((V::Null, 0));
                    };
                    if path.first() != Some(&b'$') {
                        return Err(bad_path_error(&path, 0));
                    }
                    if path.len() == 1 {
                        return Ok((V::Null, 0));
                    }
                    p.e_edit = JEDIT_DEL;
                    p.delta = 0;
                    let rc = lookup_step(&mut p, 0, path.get(1..).unwrap_or_default(), 0, b'$');
                    if lookup_is_error(rc) {
                        if rc == LOOKUP_NOTFOUND {
                            continue;
                        }
                        return Err(bad_path_error(&path, rc));
                    }
                }
                p.e_edit = 0;
                return_parse(&mut p, blob)
            }
            "json_array" | "jsonb_array" => {
                let mut s = JStr::default();
                s.ch(b'[');
                for a in args {
                    s.separator();
                    append_sql_value(&mut s, a);
                }
                s.ch(b']');
                let (v, _) = return_string(s, blob)?;
                // jsonArrayFunc marks its result JSON whatever its form.
                Ok((v, JSON_SUBTYPE))
            }
            "json_object" | "jsonb_object" => {
                if args.len() % 2 == 1 {
                    return Err(runtime(
                        "json_object() requires an even number of arguments",
                    ));
                }
                let mut s = JStr::default();
                s.ch(b'{');
                let mut k = 0;
                while k + 1 < args.len() {
                    let Some(V::Text(label)) = args.get(k).map(|a| &a.v) else {
                        return Err(runtime("json_object() labels must be TEXT"));
                    };
                    s.separator();
                    s.string(label);
                    s.ch(b':');
                    if let Some(v) = args.get(k + 1) {
                        append_sql_value(&mut s, v);
                    }
                    k += 2;
                }
                s.ch(b'}');
                let (v, _) = return_string(s, blob)?;
                Ok((v, JSON_SUBTYPE))
            }
            "json_quote" => {
                let mut s = JStr::default();
                if let Some(a) = args.first() {
                    append_sql_value(&mut s, a);
                }
                Ok(text_out(s.finish()?))
            }
            "json_array_length" => {
                let Some(mut p) = parse_func_arg(&arg(0))? else {
                    return Ok((V::Null, 0));
                };
                let mut i = 0;
                if args.len() == 2 {
                    let Some(path) = args.get(1).and_then(path_text) else {
                        return Ok((V::Null, 0));
                    };
                    let sub: &[u8] = if path.first() == Some(&b'$') {
                        path.get(1..).unwrap_or_default()
                    } else {
                        b"@"
                    };
                    i = lookup_step(&mut p, 0, sub, 0, b'$');
                    if lookup_is_error(i) {
                        if i == LOOKUP_NOTFOUND {
                            return Ok((V::Null, 0));
                        }
                        return Err(bad_path_error(&path, i));
                    }
                }
                let cnt = if p.b(i) & 0x0f == JSONB_ARRAY {
                    array_count(&p, i)
                } else {
                    0
                };
                Ok((V::Int(i64::from(cnt)), 0))
            }
            "json_error_position" => {
                let a0 = arg(0);
                if let Some(p) = arg_is_jsonb(&a0) {
                    return Ok((V::Int(i64::from(validity_check(&p, 0, p.n_blob(), 1))), 0));
                }
                let Some(text) = a0.as_text() else {
                    return Ok((V::Null, 0));
                };
                let mut p = Parse {
                    json: text.clone(),
                    ..Parse::default()
                };
                let mut pos: i64 = 0;
                if !convert_text_to_blob(&mut p) {
                    let mut k = 0usize;
                    while k < p.i_err as usize && text.get(k).is_some_and(|&c| c != 0) {
                        if text.get(k).copied().unwrap_or(0) & 0xc0 != 0x80 {
                            pos += 1;
                        }
                        k += 1;
                    }
                    pos += 1;
                }
                Ok((V::Int(pos), 0))
            }
            "json_extract" | "jsonb_extract" | "->" | "->>" => extract(name, args),
            "json_insert" | "jsonb_insert" => {
                odd_args("insert", args.len())?;
                insert_into_blob(args, JEDIT_INS, blob)
            }
            "json_set" | "jsonb_set" => {
                odd_args("set", args.len())?;
                insert_into_blob(args, JEDIT_SET, blob)
            }
            "json_array_insert" | "jsonb_array_insert" => {
                odd_args("array_insert", args.len())?;
                insert_into_blob(args, JEDIT_AINS, blob)
            }
            "json_replace" | "jsonb_replace" => {
                odd_args("replace", args.len())?;
                insert_into_blob(args, JEDIT_REPL, blob)
            }
            "json_patch" | "jsonb_patch" => {
                let Some(mut target) = parse_func_arg(&arg(0))? else {
                    return Ok((V::Null, 0));
                };
                let Some(patch) = parse_func_arg(&arg(1))? else {
                    return Ok((V::Null, 0));
                };
                match merge_patch(&mut target, 0, &patch, 0, 0) {
                    0 => return_parse(&mut target, blob),
                    4 => Err(runtime("JSON nested too deep")),
                    _ => Err(runtime("malformed JSON")),
                }
            }
            "json_type" => {
                let Some(mut p) = parse_func_arg(&arg(0))? else {
                    return Ok((V::Null, 0));
                };
                let mut i = 0;
                if args.len() == 2 {
                    let Some(path) = args.get(1).and_then(path_text) else {
                        return Ok((V::Null, 0));
                    };
                    if path.first() != Some(&b'$') {
                        return Err(bad_path_error(&path, 0));
                    }
                    i = lookup_step(&mut p, 0, path.get(1..).unwrap_or_default(), 0, b'$');
                    if lookup_is_error(i) {
                        if i == LOOKUP_NOTFOUND {
                            return Ok((V::Null, 0));
                        }
                        return Err(bad_path_error(&path, i));
                    }
                }
                let t = JSONB_TYPE
                    .get(usize::from(p.b(i) & 0x0f))
                    .copied()
                    .unwrap_or("");
                Ok((V::text(t), 0))
            }
            "json_pretty" => {
                let Some(mut p) = parse_func_arg(&arg(0))? else {
                    return Ok((V::Null, 0));
                };
                let indent: Vec<u8> = match args.get(1).and_then(path_text) {
                    Some(t) if args.len() > 1 => t,
                    _ => b"    ".to_vec(),
                };
                let mut s = JStr::default();
                let mut level = 0u32;
                blob_to_pretty(&mut p, 0, &mut s, &indent, &mut level);
                Ok((V::Text(s.finish()?), 0))
            }
            "json_valid" => {
                let mut flags: u8 = 1;
                if args.len() == 2 {
                    let f = arg(1).as_int();
                    if !(1..=15).contains(&f) {
                        return Err(runtime(
                            "FLAGS parameter to json_valid() must be between 1 and 15",
                        ));
                    }
                    flags = (f & 0x0f) as u8;
                }
                let a0 = arg(0);
                let mut res = 0;
                match &a0 {
                    V::Null => return Ok((V::Null, 0)),
                    V::Blob(_) => {
                        if let Some(py) = arg_is_jsonb(&a0) {
                            if flags & 0x04 != 0 {
                                res = 1;
                            } else if flags & 0x08 != 0 {
                                res = i64::from(validity_check(&py, 0, py.n_blob(), 1) == 0);
                            }
                            return Ok((V::Int(res), 0));
                        }
                    }
                    _ => {}
                }
                if flags & 0x3 != 0 {
                    let text = a0.as_text().unwrap_or_default();
                    if !text.is_empty() {
                        let mut p = Parse {
                            json: text,
                            ..Parse::default()
                        };
                        if convert_text_to_blob(&mut p) && (flags & 0x02 != 0 || !p.has_nonstd) {
                            res = 1;
                        }
                    }
                }
                Ok((V::Int(res), 0))
            }
            _ => Err(runtime("")),
        }
    })())
    .filter(|_| {
        matches!(
            name,
            "json"
                | "jsonb"
                | "json_remove"
                | "jsonb_remove"
                | "json_array"
                | "jsonb_array"
                | "json_object"
                | "jsonb_object"
                | "json_quote"
                | "json_array_length"
                | "json_error_position"
                | "json_extract"
                | "jsonb_extract"
                | "->"
                | "->>"
                | "json_insert"
                | "jsonb_insert"
                | "json_set"
                | "jsonb_set"
                | "json_array_insert"
                | "jsonb_array_insert"
                | "json_replace"
                | "jsonb_replace"
                | "json_patch"
                | "jsonb_patch"
                | "json_type"
                | "json_pretty"
                | "json_valid"
        )
    })
}

fn all_alnum(z: &[u8]) -> bool {
    z.iter().all(|&c| is_alnum(c) || c == b'_')
}

/// `jsonExtractFunc`.
fn extract(name: &str, args: &[Arg]) -> Result<Out, Error> {
    let (json_flag, sql_flag, blob) = match name {
        "->" => (true, false, false),
        "->>" => (false, true, false),
        "jsonb_extract" => (false, false, true),
        _ => (false, false, false),
    };
    let abpath = json_flag || sql_flag;
    if args.len() < 2 {
        return Ok((V::Null, 0));
    }
    let Some(mut p) = parse_func_arg(&args.first().map(|a| a.v.clone()).unwrap_or(V::Null))? else {
        return Ok((V::Null, 0));
    };
    let mut jx = JStr::default();
    let multi = args.len() > 2;
    if multi {
        jx.ch(b'[');
    }
    for a in args.iter().skip(1) {
        let Some(path) = path_text(a) else {
            return Ok((V::Null, 0));
        };
        let j;
        if path.first() == Some(&b'$') {
            j = lookup_step(&mut p, 0, path.get(1..).unwrap_or_default(), 0, b'$');
        } else if abpath {
            let mut t = Vec::new();
            if matches!(a.v, V::Int(_)) {
                t.push(b'[');
                if path.first() == Some(&b'-') {
                    t.push(b'#');
                }
                t.extend_from_slice(&path);
                t.push(b']');
            } else if all_alnum(&path) {
                t.push(b'.');
                t.extend_from_slice(&path);
            } else if path.first() == Some(&b'[') && path.len() >= 3 && path.last() == Some(&b']') {
                t.extend_from_slice(&path);
            } else {
                t.extend_from_slice(b".\"");
                t.extend_from_slice(&path);
                t.push(b'"');
            }
            // A multi-path call restarts its string here (jsonStringInit): only `->` and
            // `->>`, which take one path, get here.
            jx = JStr::default();
            j = lookup_step(&mut p, 0, &t, 0, b'$');
        } else {
            return Err(bad_path_error(&path, 0));
        }
        if j < p.n_blob() {
            if !multi {
                if json_flag {
                    let mut s = JStr::default();
                    blob_to_text(&mut p, j, &mut s);
                    return Ok(text_out(s.finish()?));
                }
                let v = return_from_blob(&mut p, j, 0, blob)?;
                let st = if !sql_flag && !blob && p.b(j) & 0x0f >= JSONB_ARRAY {
                    JSON_SUBTYPE
                } else {
                    0
                };
                return Ok((v, st));
            }
            jx.separator();
            blob_to_text(&mut p, j, &mut jx);
        } else if j == LOOKUP_NOTFOUND {
            if !multi {
                return Ok((V::Null, 0));
            }
            jx.separator();
            jx.raw(b"null");
        } else {
            return Err(bad_path_error(&path, j));
        }
    }
    if multi {
        jx.ch(b']');
        let (v, _) = return_string(jx, blob)?;
        return Ok((v, if blob { 0 } else { JSON_SUBTYPE }));
    }
    Ok((V::Null, 0))
}

/// `jsonMergePatch`: 0 ok, 1 bad target, 2 bad patch, 4 too deep.
fn merge_patch(t: &mut Parse, i_target: u32, pp: &Parse, i_patch: u32, depth: u32) -> u8 {
    let x = pp.b(i_patch) & 0x0f;
    if x != JSONB_OBJECT {
        let (n, sz) = pp.payload_size(i_patch);
        let sz_patch = n + sz;
        let (n, sz) = t.payload_size(i_target);
        let sz_target = n + sz;
        let ins = pp.slice(i_patch, sz_patch).to_vec();
        t.edit(i_target, sz_target, Some(&ins), sz_patch);
        return 0;
    }
    let x = t.b(i_target) & 0x0f;
    if x != JSONB_OBJECT {
        let (n, sz) = t.payload_size(i_target);
        t.edit(i_target + n, sz, None, 0);
        let x = t.b(i_target);
        if let Some(b) = t.blob.get_mut(i_target as usize) {
            *b = (x & 0xf0) | JSONB_OBJECT;
        }
    }
    let (n, sz) = pp.payload_size(i_patch);
    if n == 0 {
        return 2;
    }
    let mut ipc = i_patch + n;
    let ipe = ipc + sz;
    let (n, sz) = t.payload_size(i_target);
    if n == 0 {
        return 1;
    }
    let its = i_target + n;
    let ite_be = its + sz;
    while ipc < ipe {
        let ipl = ipc;
        let epl = pp.b(ipc) & 0x0f;
        if !(JSONB_TEXT..=JSONB_TEXTRAW).contains(&epl) {
            return 2;
        }
        let (npl, szpl) = pp.payload_size(ipc);
        if npl == 0 {
            return 2;
        }
        let ipv = ipc + npl + szpl;
        if ipv >= ipe {
            return 2;
        }
        let (npv, szpv) = pp.payload_size(ipv);
        if npv == 0 {
            return 2;
        }
        ipc = ipv + npv + szpv;
        if ipc > ipe {
            return 2;
        }
        let mut itc = its;
        let ite = (i64::from(ite_be) + t.delta) as u32;
        let (mut itl, mut ntl, mut sztl, mut itv, mut ntv, mut sztv) = (0, 0, 0, 0, 0, 0);
        while itc < ite {
            itl = itc;
            let etl = t.b(itc) & 0x0f;
            if !(JSONB_TEXT..=JSONB_TEXTRAW).contains(&etl) {
                return 1;
            }
            (ntl, sztl) = t.payload_size(itc);
            if ntl == 0 {
                return 1;
            }
            itv = itl + ntl + sztl;
            if itv >= ite {
                return 1;
            }
            (ntv, sztv) = t.payload_size(itv);
            if ntv == 0 {
                return 1;
            }
            if itv + ntv + sztv > ite {
                return 1;
            }
            let eq = label_compare(
                pp.slice(ipl + npl, szpl),
                epl == JSONB_TEXT || epl == JSONB_TEXTRAW,
                t.slice(itl + ntl, sztl),
                etl == JSONB_TEXT || etl == JSONB_TEXTRAW,
            );
            if eq {
                break;
            }
            itc = itv + ntv + sztv;
        }
        let x = pp.b(ipv) & 0x0f;
        if itc < ite {
            if x == 0 {
                t.edit(itl, ntl + sztl + ntv + sztv, None, 0);
            } else {
                let saved = t.delta;
                t.delta = 0;
                if depth >= JSON_MAX_DEPTH {
                    return 4;
                }
                let rc = merge_patch(t, itv, pp, ipv, depth + 1);
                if rc != 0 {
                    return rc;
                }
                t.delta += saved;
            }
        } else if x > 0 {
            let sz_new = szpl + npl;
            if pp.b(ipv) & 0x0f != JSONB_OBJECT {
                let mut ins = pp.slice(ipl, sz_new).to_vec();
                ins.extend_from_slice(pp.slice(ipv, szpv + npv));
                let ni = ins.len() as u32;
                t.edit(ite, 0, Some(&ins), ni);
            } else {
                let mut ins = pp.slice(ipl, sz_new).to_vec();
                ins.push(0x00);
                let ni = ins.len() as u32;
                t.edit(ite, 0, Some(&ins), ni);
                let saved = t.delta;
                t.delta = 0;
                if depth >= JSON_MAX_DEPTH {
                    return 4;
                }
                let rc = merge_patch(t, ite + sz_new, pp, ipv, depth + 1);
                if rc != 0 {
                    return rc;
                }
                t.delta += saved;
            }
        }
    }
    if t.delta != 0 {
        t.after_edit_size_adjust(i_target);
    }
    0
}

/// `json_group_array` / `json_group_object` (and the jsonb forms) over the rows of one group
/// (each row: the arguments with their subtypes).
pub fn aggregate(name: &str, rows: &[Vec<Arg>]) -> Option<Result<Out, Error>> {
    let blob = name.starts_with("jsonb");
    let object = name.ends_with("object");
    if !matches!(
        name,
        "json_group_array" | "jsonb_group_array" | "json_group_object" | "jsonb_group_object"
    ) {
        return None;
    }
    Some((|| -> Result<Out, Error> {
        if rows.is_empty() {
            return Ok(if blob {
                (V::Blob(vec![if object { 0x0c } else { 0x0b }]), 0)
            } else {
                (V::text(if object { "{}" } else { "[]" }), JSON_SUBTYPE)
            });
        }
        let mut s = JStr::default();
        s.ch(if object { b'{' } else { b'[' });
        let mut has_at = false;
        for (k, r) in rows.iter().enumerate() {
            if k > 0 && s.buf.len() > 1 {
                s.ch(b',');
            }
            if object {
                let label = r.first().and_then(|a| a.v.as_text()).map(|t| {
                    let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
                    t.get(..end).map(<[u8]>::to_vec).unwrap_or_default()
                });
                match label {
                    Some(l) => {
                        s.string(&l);
                        s.ch(b':');
                        if let Some(v) = r.get(1) {
                            append_sql_value(&mut s, v);
                        }
                    }
                    None => {
                        // A NULL label: the entry is marked and dropped at the end.
                        if let Some(b0) = s.buf.first_mut() {
                            *b0 = b'@';
                        }
                        s.ch(b'@');
                        has_at = true;
                    }
                }
            } else if let Some(v) = r.first() {
                append_sql_value(&mut s, v);
            }
        }
        s.ch(if object { b'}' } else { b']' });
        if s.failed() {
            return Err(runtime(
                s.err.clone().unwrap_or_else(|| "malformed JSON".into()),
            ));
        }
        if object && (has_at || s.buf.first() != Some(&b'{')) {
            let z = std::mem::take(&mut s.buf);
            let mut out = vec![b'{'];
            let mut in_str = false;
            let mut i = 1;
            while i < z.len() {
                let c = z.get(i).copied().unwrap_or(0);
                if c == b'"' {
                    in_str = !in_str;
                    out.push(b'"');
                } else if c == b'\\' {
                    out.push(b'\\');
                    i += 1;
                    out.push(z.get(i).copied().unwrap_or(0));
                } else if c == b'@' && !in_str {
                    if z.get(i + 1) == Some(&b',') {
                        i += 1;
                    } else if out.last() == Some(&b',') {
                        out.pop();
                    }
                } else {
                    out.push(c);
                }
                i += 1;
            }
            s.buf = out;
        }
        let t = s.finish()?;
        if blob {
            Ok((string_as_blob(&t), 0))
        } else {
            Ok((V::Text(t), JSON_SUBTYPE))
        }
    })())
}

/// The rows of `json_each` / `json_tree` / `jsonb_each` / `jsonb_tree` called with
/// `(json[, root])` (`jsonEachFilter` + `jsonEachNext` + `jsonEachColumn`): columns key,
/// value, type, atom, id, parent, fullkey, path, json, root.
pub(super) fn each_rows(eng: &Engine, name: &str, argv: &[V]) -> Result<Vec<SrcRow>, Error> {
    let e_mode: u8 = if name.starts_with("jsonb") { 2 } else { 1 };
    let recursive = name.ends_with("tree");
    let Some(json_arg) = argv.first() else {
        // xBestIndex with no `json` constraint: idxNum 0, no rows.
        return Ok(Vec::new());
    };
    let mut p = match arg_is_jsonb(json_arg) {
        Some(p) => p,
        None => {
            let Some(text) = json_arg.as_text() else {
                return Ok(Vec::new());
            };
            let mut p = Parse {
                json: text,
                ..Parse::default()
            };
            if !convert_text_to_blob(&mut p) {
                return Err(runtime("malformed JSON"));
            }
            p
        }
    };
    let mut cur = EachCursor {
        recursive,
        e_mode,
        ..EachCursor::default()
    };
    let i;
    if argv.len() >= 2 {
        let Some(root) = argv.get(1).and_then(|v| {
            v.as_text().map(|t| {
                let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
                t.get(..end).map(<[u8]>::to_vec).unwrap_or_default()
            })
        }) else {
            return Ok(Vec::new());
        };
        if root.first() != Some(&b'$') {
            return Err(bad_path_error(&root, 0));
        }
        cur.n_root = root.len() as u32;
        if root.len() == 1 {
            i = 0;
            cur.i = 0;
            cur.e_type = 0;
        } else {
            i = lookup_step(&mut p, 0, root.get(1..).unwrap_or_default(), 0, b'$');
            if lookup_is_error(i) {
                if i == LOOKUP_NOTFOUND {
                    return Ok(Vec::new());
                }
                return Err(bad_path_error(&root, 0));
            }
            if p.i_label != 0 {
                cur.i = p.i_label;
                cur.e_type = JSONB_OBJECT;
            } else {
                cur.i = i;
                cur.e_type = JSONB_ARRAY;
            }
        }
        cur.path = root;
    } else {
        i = 0;
        cur.i = 0;
        cur.e_type = 0;
        cur.n_root = 1;
        cur.path = b"$".to_vec();
    }
    let (n, sz) = p.payload_size(i);
    cur.i_end = i + n + sz;
    if p.b(i) & 0x0f >= JSONB_ARRAY && !recursive {
        cur.i = i + n;
        cur.e_type = p.b(i) & 0x0f;
        cur.parents = vec![Parent {
            i_head: cur.i,
            i_value: i,
            i_end: cur.i_end,
            n_path: 0,
            i_key: 0,
        }];
    }
    let json_col = if p.from_text {
        let t = json_arg.as_text().unwrap_or_default();
        let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
        V::Text(t.get(..end).map(<[u8]>::to_vec).unwrap_or_default())
    } else {
        V::Blob(p.blob.clone())
    };
    let mut rows = Vec::new();
    while cur.i < cur.i_end {
        eng.spend(1)?;
        let row = cur.columns(&mut p, &json_col)?;
        rows.push((i64::from(cur.rowid), Rc::new(row)));
        cur.next(&mut p)?;
    }
    Ok(rows)
}

#[derive(Default, Clone)]
struct Parent {
    i_head: u32,
    i_value: u32,
    i_end: u32,
    n_path: u32,
    i_key: i64,
}

#[derive(Default)]
struct EachCursor {
    rowid: u32,
    i: u32,
    i_end: u32,
    n_root: u32,
    e_type: u8,
    recursive: bool,
    e_mode: u8,
    parents: Vec<Parent>,
    path: Vec<u8>,
}

impl EachCursor {
    fn skip_label(&self, p: &Parse) -> u32 {
        if self.e_type == JSONB_OBJECT {
            let (n, sz) = p.payload_size(self.i);
            let mut s = sz + self.i + n;
            if s >= p.n_blob() {
                s = self.i;
            }
            s
        } else {
            self.i
        }
    }

    fn append_path_name(&mut self, p: &Parse) {
        if self.e_type == JSONB_ARRAY {
            let k = self.parents.last().map(|x| x.i_key).unwrap_or(0);
            self.path.extend_from_slice(format!("[{k}]").as_bytes());
        } else {
            let (n, sz) = p.payload_size(self.i);
            let z = p.slice(self.i + n, sz).to_vec();
            let need_quote = z.is_empty()
                || !is_alpha(z.first().copied().unwrap_or(0))
                || z.iter().any(|&c| !is_alnum(c));
            if need_quote {
                self.path.extend_from_slice(b".\"");
                self.path.extend_from_slice(&z);
                self.path.push(b'"');
            } else {
                self.path.push(b'.');
                self.path.extend_from_slice(&z);
            }
        }
    }

    fn next(&mut self, p: &mut Parse) -> Result<(), Error> {
        if self.recursive {
            let mut level_change = false;
            let i = self.skip_label(p);
            let x = p.b(i) & 0x0f;
            let (n, sz) = p.payload_size(i);
            if n == 0 {
                return Err(runtime("malformed JSON"));
            }
            if x == JSONB_OBJECT || x == JSONB_ARRAY {
                level_change = true;
                let parent = Parent {
                    i_head: self.i,
                    i_value: i,
                    i_end: i + n + sz,
                    i_key: -1,
                    n_path: self.path.len() as u32,
                };
                if self.e_type != 0 && !self.parents.is_empty() {
                    self.append_path_name(p);
                }
                self.parents.push(parent);
                self.i = i + n;
            } else {
                self.i = i + n + sz;
            }
            while let Some(last) = self.parents.last() {
                if self.i < last.i_end {
                    break;
                }
                let np = last.n_path as usize;
                self.parents.pop();
                self.path.truncate(np);
                level_change = true;
            }
            if level_change {
                self.e_type = match self.parents.last() {
                    Some(pp) => p.b(pp.i_value) & 0x0f,
                    None => 0,
                };
            }
        } else {
            let i = self.skip_label(p);
            let (n, sz) = p.payload_size(i);
            if n == 0 {
                return Err(runtime("malformed JSON"));
            }
            self.i = i + n + sz;
        }
        if self.e_type == JSONB_ARRAY
            && let Some(last) = self.parents.last_mut()
        {
            last.i_key += 1;
        }
        self.rowid += 1;
        Ok(())
    }

    fn path_length(&self, p: &mut Parse) -> usize {
        let mut n = self.path.len();
        if self.rowid == 0 && self.recursive && n >= 2 {
            while n > 1 {
                n -= 1;
                let c = self.path.get(n).copied().unwrap_or(0);
                if c == b'[' || c == b'.' {
                    let sub = self.path.get(1..n).unwrap_or_default().to_vec();
                    let x = lookup_step(p, 0, &sub, 0, b'$');
                    if lookup_is_error(x) {
                        continue;
                    }
                    let (hn, _) = p.payload_size(x);
                    if x + hn == self.i {
                        break;
                    }
                }
            }
        }
        n
    }

    fn columns(&mut self, p: &mut Parse, json_col: &V) -> Result<Vec<V>, Error> {
        // key
        let key = if self.parents.is_empty() {
            let mut v = V::Null;
            if self.n_root != 1 {
                let j = self.path_length(p);
                let n = self.n_root as usize - j.min(self.n_root as usize);
                if n != 0 {
                    if self.path.get(j) == Some(&b'[') {
                        let digits = self.path.get(j + 1..j + n).unwrap_or_default();
                        v = V::Int(atoi64(digits).1);
                    } else if self.path.get(j + 1) == Some(&b'"') {
                        v = V::Text(
                            self.path
                                .get(j + 2..(j + n).saturating_sub(1))
                                .unwrap_or_default()
                                .to_vec(),
                        );
                    } else {
                        v = V::Text(self.path.get(j + 1..j + n).unwrap_or_default().to_vec());
                    }
                }
            }
            v
        } else if self.e_type == JSONB_OBJECT {
            return_from_blob(p, self.i, 1, false)?
        } else {
            V::Int(self.parents.last().map(|x| x.i_key).unwrap_or(0))
        };
        let iv = self.skip_label(p);
        let value = return_from_blob(p, iv, self.e_mode, self.e_mode == 2)?;
        let t = p.b(iv) & 0x0f;
        let typ = V::text(JSONB_TYPE.get(usize::from(t)).copied().unwrap_or(""));
        let atom = if t < JSONB_ARRAY {
            return_from_blob(p, iv, 1, false)?
        } else {
            V::Null
        };
        let id = V::Int(i64::from(self.i));
        let parent = match self.parents.last() {
            Some(pp) if self.recursive => V::Int(i64::from(pp.i_head)),
            _ => V::Null,
        };
        let base = self.path.len();
        if !self.parents.is_empty() {
            self.append_path_name(p);
        }
        let fullkey = V::Text(self.path.clone());
        self.path.truncate(base);
        let pl = self.path_length(p);
        let path = V::Text(self.path.get(..pl).unwrap_or_default().to_vec());
        let root = V::Text(
            self.path
                .get(..self.n_root as usize)
                .unwrap_or_default()
                .to_vec(),
        );
        let st = V::Int(if t >= JSONB_ARRAY {
            i64::from(JSON_SUBTYPE)
        } else {
            0
        });
        Ok(vec![
            key,
            value,
            typ,
            atom,
            id,
            parent,
            fullkey,
            path,
            json_col.clone(),
            root,
            st,
        ])
    }
}
