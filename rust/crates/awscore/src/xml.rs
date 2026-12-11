//! The parts of Go's `encoding/xml` decoder (tokens of well-formed documents, entity and
//! character references, CDATA, `\r\n` normalization) and of smithy-go's XML protocol code
//! (`ExtractElement`, `GetProtocolErrorInfo`, `NewShapeDeserializerAtElement` and the shape
//! deserializer's struct/scalar reads) that awsQuery responses of STS need. Malformed
//! documents get Go's `*xml.SyntaxError` texts (`XML syntax error on line N: ...`).

use crate::schema::{Member, Model, Shape, Ty};
use crate::sjson::Val;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    Start {
        local: String,
        attrs: Vec<(String, String)>,
    },
    End {
        local: String,
    },
    Text(String),
    /// Comments, processing instructions and directives (`xml.Comment`, `xml.ProcInst`,
    /// `xml.Directive`): their Go type names.
    Other(&'static str),
}

/// Errors: a Go text (`Unsupported` is kept for callers and never produced).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XErr {
    /// `io.EOF` at the end of the document.
    Eof,
    Go(String),
    Unsupported(String),
}

pub struct Decoder<'a> {
    s: &'a str,
    i: usize,
    stack: Vec<String>,
    /// A self-closing element's pending end token.
    pending_end: Option<String>,
}

/// `*xml.SyntaxError`: `XML syntax error on line <n>: <msg>`, the line counted up to `at`.
fn syntax<T>(s: &str, at: usize, m: &str) -> Result<T, XErr> {
    let line = 1 + s
        .as_bytes()
        .get(..at.min(s.len()))
        .unwrap_or_default()
        .iter()
        .filter(|b| **b == b'\n')
        .count();
    Err(XErr::Go(format!("XML syntax error on line {line}: {m}")))
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')
}

fn local(name: &str) -> String {
    match name.split_once(':') {
        Some((_, l)) if !l.is_empty() => l.to_string(),
        _ => name.to_string(),
    }
}

impl<'a> Decoder<'a> {
    pub fn new(s: &'a str) -> Decoder<'a> {
        Decoder {
            s,
            i: 0,
            stack: Vec::new(),
            pending_end: None,
        }
    }

    /// The byte offset of the next token (raw `,innerxml` spans).
    pub fn offset(&self) -> usize {
        self.i
    }

    fn rest(&self) -> &'a str {
        self.s.get(self.i..).unwrap_or_default()
    }

    fn err<T>(&self, m: &str) -> Result<T, XErr> {
        syntax(self.s, self.i, m)
    }

    /// The error at the end of the input (`mustgetc`).
    fn eof<T>(&self, m: &str) -> Result<T, XErr> {
        syntax(self.s, self.s.len(), m)
    }

    fn name(&mut self, what: &str) -> Result<String, XErr> {
        let r = self.rest();
        let n: usize = r
            .char_indices()
            .find(|(_, c)| !is_name_char(*c))
            .map(|(i, _)| i)
            .unwrap_or(r.len());
        if n == 0 {
            if r.is_empty() {
                return self.eof("unexpected EOF");
            }
            return self.err(what);
        }
        if r.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '.') {
            return self.err(&format!("invalid XML name: {}", &r[..n]));
        }
        self.i += n;
        Ok(r[..n].to_string())
    }

    fn skip_space(&mut self) {
        let r = self.rest();
        let n = r.len() - r.trim_start_matches([' ', '\t', '\r', '\n']).len();
        self.i += n;
    }

    /// `Decoder.Token()`.
    pub fn token(&mut self) -> Result<Tok, XErr> {
        if let Some(n) = self.pending_end.take() {
            return Ok(Tok::End { local: local(&n) });
        }
        let r = self.rest();
        if r.is_empty() {
            if !self.stack.is_empty() {
                return self.eof("unexpected EOF");
            }
            return Err(XErr::Eof);
        }
        if let Some(after) = r.strip_prefix("<?") {
            let Some(end) = after.find("?>") else {
                return self.eof("unexpected EOF");
            };
            self.i += 2 + end + 2;
            return Ok(Tok::Other("xml.ProcInst"));
        }
        if let Some(after) = r.strip_prefix("<!--") {
            if let Some(dd) = after.find("--")
                && after.as_bytes().get(dd + 2) != Some(&b'>')
            {
                return syntax(
                    self.s,
                    self.i + 4 + dd + 2,
                    "invalid sequence \"--\" not allowed in comments",
                );
            }
            let Some(end) = after.find("-->") else {
                return self.eof("unexpected EOF");
            };
            self.i += 4 + end + 3;
            return Ok(Tok::Other("xml.Comment"));
        }
        if let Some(after) = r.strip_prefix("<![CDATA[") {
            let Some(end) = after.find("]]>") else {
                return self.eof("unexpected EOF in CDATA section");
            };
            let text = &after[..end];
            check_chars(self.s, self.i + 9 + end, text)?;
            self.i += 9 + end + 3;
            return Ok(Tok::Text(normalize_newlines(text)));
        }
        if let Some(after) = r.strip_prefix("<!") {
            if after.starts_with('-') {
                return syntax(self.s, self.i + 3, "invalid sequence <!- not part of <!--");
            }
            if after.starts_with('[') {
                return syntax(self.s, self.i + 3, "invalid <![ sequence");
            }
            self.i += 2 + directive_len(after)
                .ok_or_else(|| syntax::<()>(self.s, self.s.len(), "unexpected EOF").unwrap_err())?;
            return Ok(Tok::Other("xml.Directive"));
        }
        if let Some(after) = r.strip_prefix("</") {
            self.i += 2;
            let _ = after;
            let n = self.name("expected element name after </")?;
            self.skip_space();
            if !self.rest().starts_with('>') {
                if self.rest().is_empty() {
                    return self.eof("unexpected EOF");
                }
                return self.err(&format!("invalid characters between </{n} and >"));
            }
            self.i += 1;
            match self.stack.pop() {
                Some(open) if local(&open) == local(&n) => Ok(Tok::End { local: local(&n) }),
                Some(open) => self.err(&format!(
                    "element <{}> closed by </{}>",
                    local(&open),
                    local(&n)
                )),
                None => self.err(&format!("unexpected end element </{}>", local(&n))),
            }
        } else if r.starts_with('<') {
            self.i += 1;
            let n = self.name("expected element name after <")?;
            let mut attrs = Vec::new();
            loop {
                self.skip_space();
                let r = self.rest();
                if let Some(after) = r.strip_prefix("/>") {
                    let _ = after;
                    self.i += 2;
                    self.pending_end = Some(n.clone());
                    return Ok(Tok::Start {
                        local: local(&n),
                        attrs,
                    });
                }
                if r.starts_with('>') {
                    self.i += 1;
                    self.stack.push(n.clone());
                    return Ok(Tok::Start {
                        local: local(&n),
                        attrs,
                    });
                }
                let an = self.name("expected attribute name in element")?;
                self.skip_space();
                if !self.rest().starts_with('=') {
                    if self.rest().is_empty() {
                        return self.eof("unexpected EOF");
                    }
                    return self.err("attribute name without = in element");
                }
                self.i += 1;
                self.skip_space();
                let q = match self.rest().chars().next() {
                    Some(c @ ('"' | '\'')) => c,
                    None => return self.eof("unexpected EOF"),
                    _ => return self.err("unquoted or missing attribute value in element"),
                };
                self.i += 1;
                let r = self.rest();
                if let Some(lt) = r.find('<')
                    && r.find(q).is_none_or(|e| lt < e)
                {
                    return syntax(self.s, self.i + lt, "unescaped < inside quoted string");
                }
                let Some(end) = r.find(q) else {
                    return self.eof("unexpected EOF");
                };
                let raw = &r[..end];
                let v = unescape(self.s, self.i, raw)?;
                self.i += end + 1;
                // encoding/xml keeps repeated attributes.
                attrs.push((an, v));
            }
        } else {
            let end = r.find('<').unwrap_or(r.len());
            let raw = &r[..end];
            // Go returns text outside the root as CharData too.
            let text = unescape(self.s, self.i, raw)?;
            self.i += end;
            Ok(Tok::Text(normalize_newlines(&text)))
        }
    }
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// Entity and character references.
/// `Decoder.text`: entity and character references and `]]>` (errors where the reader
/// meets them), then the character range of the result (`invalid UTF-8`, `illegal character
/// code`, reported at the end of the text), with Go's errors (`doc`/`at`: the document and
/// the offset of `s` in it, for line numbers).
fn unescape(doc: &str, at: usize, s: &str) -> Result<String, XErr> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    let mut off = at;
    loop {
        let amp = rest.find('&');
        let cdata_end = rest.find("]]>");
        if let Some(k) = cdata_end
            && amp.is_none_or(|a| k < a)
        {
            return syntax(doc, off + k + 3, "unescaped ]]> not in CDATA section");
        }
        let Some(i) = amp else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let (len, text) = if let Some(num) = after.strip_prefix('#') {
            let (hex, digits) = match num.strip_prefix('x') {
                Some(h) => (true, h),
                None => (false, num),
            };
            let n = digits
                .bytes()
                .take_while(|c| c.is_ascii_digit() || hex && c.is_ascii_hexdigit())
                .count();
            let len = 1 + usize::from(hex) + n;
            let text = if after[len..].starts_with(';') {
                u64::from_str_radix(&digits[..n], if hex { 16 } else { 10 })
                    .ok()
                    .filter(|v| *v <= 0x10_FFFF)
                    // string(rune(n)): surrogates become U+FFFD.
                    .map(|v| char::from_u32(v as u32).unwrap_or('\u{FFFD}'))
            } else {
                None
            };
            (len, text)
        } else {
            let len = after
                .char_indices()
                .find(|(_, c)| !(is_name_char(*c) || !c.is_ascii()))
                .map(|(k, _)| k)
                .unwrap_or(after.len());
            let text = if after[len..].starts_with(';') {
                match &after[..len] {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "apos" => Some('\''),
                    "quot" => Some('"'),
                    _ => None,
                }
            } else {
                None
            };
            (len, text)
        };
        let semi = after[len..].starts_with(';');
        let consumed = len + usize::from(semi);
        if off + i + 1 + len == doc.len() {
            return syntax(doc, doc.len(), "unexpected EOF");
        }
        match text {
            Some(c) => out.push(c),
            None => {
                let ent = &after[..len];
                let m = if semi {
                    format!("invalid character entity &{ent};")
                } else {
                    format!("invalid character entity &{ent} (no semicolon)")
                };
                return syntax(doc, off + i + 1 + consumed, &m);
            }
        }
        off += i + 1 + consumed;
        rest = &after[consumed..];
    }
    check_chars(doc, at + s.len(), &out)?;
    Ok(out)
}

/// Stands for a byte sequence that is not UTF-8 in [`decoder_text`] (a noncharacter that
/// real responses do not carry).
const INVALID: char = '\u{10FFFF}';

/// A response body as the tokenizer reads it: each invalid UTF-8 sequence becomes
/// [`INVALID`], which text and attribute values report as Go's `invalid UTF-8` when the
/// decoder reaches it (Go never reads what lies after the part it decodes).
pub fn decoder_text(b: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(b) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => {
            let mut out = String::with_capacity(b.len());
            for chunk in b.utf8_chunks() {
                out.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    out.push(INVALID);
                }
            }
            std::borrow::Cow::Owned(out)
        }
    }
}

/// `isInCharacterRange` over text: Go's `illegal character code U+XXXX` (and `invalid
/// UTF-8` for [`INVALID`]).
fn check_chars(doc: &str, at: usize, s: &str) -> Result<(), XErr> {
    match s
        .char_indices()
        .find(|(_, c)| *c == INVALID || !in_character_range(*c))
    {
        None => Ok(()),
        Some((_, INVALID)) => syntax(doc, at, "invalid UTF-8"),
        Some((_, c)) => syntax(
            doc,
            at,
            &format!("illegal character code U+{:04X}", u32::from(c)),
        ),
    }
}

fn in_character_range(c: char) -> bool {
    let r = u32::from(c);
    r == 0x09
        || r == 0x0A
        || r == 0x0D
        || (0x20..=0xD7FF).contains(&r)
        || (0xE000..=0xFFFD).contains(&r)
        || (0x10000..=0x10FFFF).contains(&r)
}

/// The length of a directive after `<!` up to and including its `>` (Go's nesting, quote and
/// comment rules); `None` at the end of the input.
fn directive_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let (mut i, mut depth, mut inquote) = (0usize, 0i64, 0u8);
    loop {
        let c = *b.get(i)?;
        i += 1;
        if inquote == 0 && c == b'>' && depth == 0 {
            return Some(i);
        }
        if c == inquote {
            inquote = 0;
        } else if inquote != 0 {
        } else if c == b'\'' || c == b'"' {
            inquote = c;
        } else if c == b'>' {
            depth -= 1;
        } else if c == b'<' {
            if b.get(i..i + 3) == Some(b"!--".as_slice()) {
                i += 3;
                let (mut b0, mut b1) = (0u8, 0u8);
                loop {
                    let c = *b.get(i)?;
                    i += 1;
                    if b0 == b'-' && b1 == b'-' && c == b'>' {
                        break;
                    }
                    (b0, b1) = (b1, c);
                }
            } else {
                // A partial `<!-` match is re-read from its first differing byte.
                depth += 1;
            }
        }
    }
}

/// `GetProtocolErrorInfo`: (code, message); `Err(Eof)` when there is no `<Error>` element.
pub fn protocol_error_info(payload: &str) -> Result<(String, String, Option<String>), XErr> {
    let mut d = Decoder::new(payload);
    let elem_start = loop {
        let at = d.i;
        match d.token()? {
            Tok::Start { local, .. } if local.eq_ignore_ascii_case("Error") => break at,
            _ => continue,
        }
    };
    // The element's direct children named Code / Message (last one wins); the element is
    // kept for modeled errors.
    let (mut code, mut message) = (String::new(), String::new());
    let mut depth = 1;
    let mut cur: Option<String> = None;
    let mut text = String::new();
    let mut end = elem_start;
    while depth > 0 {
        match d.token()? {
            Tok::Start { local, .. } => {
                depth += 1;
                if depth == 2 {
                    cur = Some(local);
                    text.clear();
                }
            }
            Tok::End { .. } => {
                if depth == 2
                    && let Some(c) = cur.take()
                {
                    match c.as_str() {
                        "Code" => code = text.clone(),
                        "Message" => message = text.clone(),
                        _ => {}
                    }
                }
                depth -= 1;
                if depth == 0 {
                    end = d.i;
                }
            }
            Tok::Text(t) => {
                if depth == 2 {
                    text.push_str(&t);
                }
            }
            Tok::Other(_) => {}
        }
    }
    let body = payload.get(elem_start..end).map(str::to_string);
    Ok((code, message, body))
}

/// The smithy XML shape deserializer, positioned at an element.
pub struct Deser<'a> {
    d: Decoder<'a>,
    model: &'a Model,
    peeked: Option<Tok>,
}

fn derr<T>(m: String) -> Result<T, XErr> {
    Err(XErr::Go(m))
}

impl<'a> Deser<'a> {
    /// `NewShapeDeserializerAtElement(payload, name)`.
    pub fn at_element(model: &'a Model, payload: &'a str, name: &str) -> Result<Deser<'a>, XErr> {
        let mut d = Decoder::new(payload);
        loop {
            if let Tok::Start { local, .. } = d.token()?
                && local.eq_ignore_ascii_case(name)
            {
                return Ok(Deser {
                    d,
                    model,
                    peeked: None,
                });
            }
        }
    }

    /// `NewShapeDeserializer(element)` followed by `ReadStruct`'s `ensureStart`.
    pub fn over_element(model: &'a Model, element: &'a str) -> Result<Deser<'a>, XErr> {
        let mut x = Deser {
            d: Decoder::new(element),
            model,
            peeked: None,
        };
        if x.next_start()?.is_none() {
            return derr("expected start element".into());
        }
        Ok(x)
    }

    fn token(&mut self) -> Result<Tok, XErr> {
        if let Some(t) = self.peeked.take() {
            return Ok(t);
        }
        self.d.token()
    }

    /// `nextStart`: the next start element's name, or `None` at an end element.
    fn next_start(&mut self) -> Result<Option<String>, XErr> {
        loop {
            match self.token()? {
                Tok::Start { local, .. } => return Ok(Some(local)),
                Tok::End { .. } => return Ok(None),
                _ => continue,
            }
        }
    }

    fn skip(&mut self) -> Result<(), XErr> {
        let mut depth = 1;
        while depth > 0 {
            match self.token()? {
                Tok::Start { .. } => depth += 1,
                Tok::End { .. } => depth -= 1,
                _ => {}
            }
        }
        Ok(())
    }

    fn chardata(&mut self) -> Result<String, XErr> {
        let mut buf = String::new();
        loop {
            match self.token()? {
                Tok::Text(t) => buf.push_str(&t),
                Tok::End { .. } => return Ok(buf),
                Tok::Start { .. } => return derr("unexpected token xml.StartElement".into()),
                Tok::Other(t) => return derr(format!("unexpected token {t}")),
            }
        }
    }

    /// `ReadStruct` + member loop (the struct's start element was read).
    pub fn read_struct(&mut self, s: &'a Shape) -> Result<Val, XErr> {
        let mut out: Vec<(String, Val)> = Vec::new();
        while let Some(name) = self.next_start()? {
            let Some(m) = s.members.iter().find(|m| {
                m.traits
                    .xml_name
                    .as_deref()
                    .unwrap_or(&m.name)
                    .eq_ignore_ascii_case(&name)
            }) else {
                self.skip()?;
                continue;
            };
            let v = self.read_member(m)?;
            if let Some(slot) = out.iter_mut().find(|(n, _)| *n == m.name) {
                slot.1 = v;
            } else {
                out.push((m.name.clone(), v));
            }
        }
        Ok(Val::Struct(out))
    }

    fn read_member(&mut self, m: &'a Member) -> Result<Val, XErr> {
        let Some(t) = self.model.shape(&m.target) else {
            return Err(XErr::Go(format!("unknown shape {}", m.target)));
        };
        let bits = match t.ty {
            Ty::Structure => return self.read_struct(t),
            Ty::String | Ty::Enum => return Ok(Val::Str(self.chardata()?)),
            Ty::Timestamp => {
                // smithytime.ParseDateTime (its error unwrapped by the deserializer).
                let text = self.chardata()?;
                return match parse_date_time(&text) {
                    Some(n) => Ok(Val::Int(n)),
                    None => crate::sjson::try_parse(&text, crate::sjson::DATE_TIME_LAYOUTS)
                        .map(|t| Val::Int(crate::sjson::time_nanos(&t)))
                        .map_err(XErr::Go),
                };
            }
            Ty::Byte => 8,
            Ty::Short => 16,
            Ty::Integer | Ty::IntEnum => 32,
            Ty::Long => 64,
            _ => {
                return Err(XErr::Go(format!("an XML {:?} member", t.ty)));
            }
        };
        let text = self.chardata()?;
        parse_int_bits(&text, bits).map(Val::Int)
    }
}

/// `strconv.ParseInt(s, 10, bits)` with Go's error text.
fn parse_int_bits(s: &str, bits: u32) -> Result<i64, XErr> {
    let q = crate::awscfg::go_quote(s).unwrap_or_default();
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return derr(format!("strconv.ParseInt: parsing {q}: invalid syntax"));
    }
    let v: i128 = s
        .parse()
        .map_err(|_| XErr::Go(format!("strconv.ParseInt: parsing {q}: value out of range")))?;
    let max = (1i128 << (bits - 1)) - 1;
    if v > max || v < -max - 1 {
        return derr(format!("strconv.ParseInt: parsing {q}: value out of range"));
    }
    Ok(v as i64)
}

/// `smithytime.ParseDateTime` for RFC 3339 texts (`Z` or a numeric offset, optional
/// fraction, or no zone): Unix nanoseconds. Anything else: `None`.
pub fn parse_date_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        if !t.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        t.parse().ok()
    };
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') || b.get(10) != Some(&b'T') {
        return None;
    }
    if b.get(13) != Some(&b':') || b.get(16) != Some(&b':') {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let mut i = 19;
    let mut nanos = 0i64;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        let mut j = start;
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j == start || j - start > 9 {
            return None;
        }
        let frac = s.get(start..j)?;
        nanos = frac.parse::<i64>().ok()? * 10i64.pow(9 - (j - start) as u32);
        i = j;
    }
    let offset = match s.get(i..)? {
        "" | "Z" => 0,
        z if z.len() == 6 && (z.starts_with('+') || z.starts_with('-')) && &z[3..4] == ":" => {
            let hh: i64 = z.get(1..3)?.parse().ok()?;
            let mm: i64 = z.get(4..6)?.parse().ok()?;
            if hh > 23 || mm > 59 {
                return None;
            }
            let o = hh * 3600 + mm * 60;
            if z.starts_with('-') { -o } else { o }
        }
        _ => return None,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > *mdays.get(mo as usize - 1)?
        || h > 23
        || mi > 59
        || sec > 59
    {
        return None;
    }
    let days = crate::rt::days_from_civil(y, mo as u32, d as u32);
    // Unix nanoseconds in an i64 cover 1677-09-21..2262-04-11: a date outside that range
    // is None (callers then use Go's general parser, clamped) rather than an overflow.
    (days * 86_400 + h * 3600 + mi * 60 + sec - offset)
        .checked_mul(crate::rt::SECOND)?
        .checked_add(nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let mut d = Decoder::new(
            "<?xml version=\"1.0\"?>\n<a x='1'><b>t &amp; &#65;</b><c/><!-- k --></a>",
        );
        assert_eq!(d.token(), Ok(Tok::Other("xml.ProcInst")));
        assert_eq!(d.token(), Ok(Tok::Text("\n".into())));
        assert!(matches!(d.token(), Ok(Tok::Start { local, .. }) if local == "a"));
        assert!(matches!(d.token(), Ok(Tok::Start { local, .. }) if local == "b"));
        assert_eq!(d.token(), Ok(Tok::Text("t & A".into())));
        assert_eq!(d.token(), Ok(Tok::End { local: "b".into() }));
        assert!(matches!(d.token(), Ok(Tok::Start { local, .. }) if local == "c"));
        assert_eq!(d.token(), Ok(Tok::End { local: "c".into() }));
        assert_eq!(d.token(), Ok(Tok::Other("xml.Comment")));
        assert_eq!(d.token(), Ok(Tok::End { local: "a".into() }));
        assert_eq!(d.token(), Err(XErr::Eof));
    }

    #[test]
    fn error_info() {
        let x = "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no &lt;way&gt;</Message></Error><RequestId>r</RequestId></ErrorResponse>";
        let (c, m, _) = protocol_error_info(x).expect("info");
        assert_eq!((c.as_str(), m.as_str()), ("AccessDenied", "no <way>"));
        assert_eq!(protocol_error_info("Forbidden").err(), Some(XErr::Eof));
    }

    #[test]
    fn dates() {
        assert_eq!(parse_date_time("1970-01-01T00:00:01Z"), Some(1_000_000_000));
        assert_eq!(
            parse_date_time("1970-01-01T00:00:01.5+00:00"),
            Some(1_500_000_000)
        );
        assert_eq!(parse_date_time("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_date_time("yesterday"), None);
        assert_eq!(parse_date_time("0001-01-01T00:00:00Z"), None);
        assert_eq!(parse_date_time("9999-12-31T23:59:59Z"), None);
    }

    /// Go 1.27 `encoding/xml` token streams and errors (probed with `xml.NewDecoder`).
    #[test]
    fn syntax_errors_as_go() {
        let run = |b: &[u8]| -> Vec<String> {
            let text = decoder_text(b);
            let mut d = Decoder::new(&text);
            let mut out = Vec::new();
            loop {
                match d.token() {
                    Err(XErr::Eof) => break,
                    Err(XErr::Go(t)) | Err(XErr::Unsupported(t)) => {
                        out.push(format!("ERR:{t}"));
                        break;
                    }
                    Ok(Tok::Start { .. }) => out.push("S".into()),
                    Ok(Tok::End { .. }) => out.push("E".into()),
                    Ok(Tok::Text(_)) => out.push("T".into()),
                    Ok(Tok::Other(k)) => out.push(k.into()),
                }
            }
            out
        };
        let e = |m: &str| format!("ERR:XML syntax error on line 1: {m}");
        let cases: Vec<(&[u8], Vec<String>)> = vec![
            (
                b"<a></b>",
                vec!["S".into(), e("element <a> closed by </b>")],
            ),
            (
                b"<!DOCTYPE x [<!ENTITY y \"z\">]><a/>",
                vec!["xml.Directive".into(), "S".into(), "E".into()],
            ),
            (
                b"<a>x &foo; y</a>",
                vec!["S".into(), e("invalid character entity &foo;")],
            ),
            (b"<a>\xff</a>", vec!["S".into(), e("invalid UTF-8")]),
            (b"<a>", vec!["S".into(), e("unexpected EOF")]),
            (b"<a x='1' x='2'/>", vec!["S".into(), "E".into()]),
            (b"</a>", vec![e("unexpected end element </a>")]),
            (
                b"<a>\n<b x=1/></a>",
                vec![
                    "S".into(),
                    "T".into(),
                    "ERR:XML syntax error on line 2: unquoted or missing attribute value in element"
                        .into(),
                ],
            ),
            (
                b"<a>x &amp y</a>",
                vec![
                    "S".into(),
                    e("invalid character entity &amp (no semicolon)"),
                ],
            ),
            (
                b"<a>]]></a>",
                vec!["S".into(), e("unescaped ]]> not in CDATA section")],
            ),
            (
                b"<a>\x01</a>",
                vec!["S".into(), e("illegal character code U+0001")],
            ),
            (
                b"<a><!-- x -- y --></a>",
                vec![
                    "S".into(),
                    e("invalid sequence \"--\" not allowed in comments"),
                ],
            ),
            (b"<a x='<'/>", vec![e("unescaped < inside quoted string")]),
            (
                b"<a>&#0;</a>",
                vec!["S".into(), e("illegal character code U+0000")],
            ),
            (b"<1a/>", vec![e("invalid XML name: 1a")]),
            (
                b"<![CDATA[x]]><a/>",
                vec!["T".into(), "S".into(), "E".into()],
            ),
        ];
        for (input, want) in cases {
            assert_eq!(run(input), want, "{}", String::from_utf8_lossy(input));
        }
    }
}
