//! Go's `encoding/pem` `Decode` and the standard base64 decoder it uses.

use std::collections::BTreeMap;

/// A `pem.Block`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Block {
    /// The type from the preamble (`CERTIFICATE`, `RSA PRIVATE KEY`, ...).
    pub type_: String,
    /// Optional headers.
    pub headers: BTreeMap<String, String>,
    /// The decoded contents.
    pub bytes: Vec<u8>,
}

fn trim_right_space_tab(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

fn trim_space(s: &[u8]) -> &[u8] {
    let is = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = s.iter().position(|c| !is(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !is(c)).map_or(start, |i| i + 1);
    s.get(start..end).unwrap_or_default()
}

/// `getLine`: (line without the trailing `\r\n`/`\n` and spaces/tabs, rest, consumed).
fn get_line(data: &[u8]) -> (&[u8], &[u8], usize) {
    let (i, j) = match data.iter().position(|&c| c == b'\n') {
        None => (data.len(), data.len()),
        Some(i) => {
            let j = i + 1;
            let i = if i > 0 && data.get(i - 1) == Some(&b'\r') {
                i - 1
            } else {
                i
            };
            (i, j)
        }
    };
    (
        trim_right_space_tab(data.get(..i).unwrap_or_default()),
        data.get(j..).unwrap_or_default(),
        j,
    )
}

fn index(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn last_index(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(hay.len());
    }
    hay.windows(needle.len()).rposition(|w| w == needle)
}

const PEM_START: &[u8] = b"\n-----BEGIN ";
const PEM_END: &[u8] = b"\n-----END ";
const PEM_END_OF_LINE: &[u8] = b"-----";

/// `pem.Decode`: the first block and the rest, or `None` and the whole input.
pub fn decode(data: &[u8]) -> (Option<Block>, &[u8]) {
    let mut rest = data;
    let mut end_trailer_index: isize = 0;
    loop {
        if end_trailer_index < 0 || end_trailer_index as usize > rest.len() {
            return (None, data);
        }
        rest = rest.get(end_trailer_index as usize..).unwrap_or_default();
        let Some(end_index) = index(rest, PEM_END) else {
            return (None, data);
        };
        let mut end_index = end_index as isize;
        end_trailer_index = end_index + PEM_END.len() as isize;
        let begin = last_index(
            rest.get(..end_index as usize).unwrap_or_default(),
            PEM_START.get(1..).unwrap_or_default(),
        );
        let begin_index = match begin {
            Some(b) if b == 0 || rest.get(b - 1) == Some(&b'\n') => b,
            _ => continue,
        };
        let skip = begin_index + PEM_START.len() - 1;
        rest = rest.get(skip..).unwrap_or_default();
        end_index -= skip as isize;
        end_trailer_index -= skip as isize;
        let (type_line, r, consumed) = get_line(rest);
        rest = r;
        end_index -= consumed as isize;
        end_trailer_index -= consumed as isize;
        let Some(type_line) = type_line.strip_suffix(PEM_END_OF_LINE) else {
            continue;
        };
        let mut block = Block {
            type_: String::from_utf8_lossy(type_line).into_owned(),
            ..Block::default()
        };
        let mut eof = false;
        loop {
            if rest.is_empty() {
                eof = true;
                break;
            }
            let (line, next, consumed) = get_line(rest);
            let Some(c) = line.iter().position(|&b| b == b':') else {
                break;
            };
            let key = trim_space(line.get(..c).unwrap_or_default());
            let val = trim_space(line.get(c + 1..).unwrap_or_default());
            block.headers.insert(
                String::from_utf8_lossy(key).into_owned(),
                String::from_utf8_lossy(val).into_owned(),
            );
            rest = next;
            end_index -= consumed as isize;
            end_trailer_index -= consumed as isize;
        }
        if eof {
            return (None, data);
        }
        if !block.headers.is_empty() && end_index < 0 {
            continue;
        }
        let Some(end_trailer) = usize::try_from(end_trailer_index)
            .ok()
            .and_then(|i| rest.get(i..))
        else {
            continue;
        };
        let end_trailer_len = type_line.len() + PEM_END_OF_LINE.len();
        if end_trailer.len() < end_trailer_len {
            continue;
        }
        let (end_trailer, rest_of_end_line) = end_trailer.split_at(end_trailer_len);
        if !end_trailer.starts_with(type_line) || !end_trailer.ends_with(PEM_END_OF_LINE) {
            continue;
        }
        if !get_line(rest_of_end_line).0.is_empty() {
            continue;
        }
        if end_index > 0 {
            let raw = rest.get(..end_index as usize).unwrap_or_default();
            let b64: Vec<u8> = raw
                .iter()
                .copied()
                .filter(|&c| c != b' ' && c != b'\t')
                .collect();
            match std_base64_decode(&b64) {
                Some(b) => block.bytes = b,
                None => continue,
            }
        }
        let after = usize::try_from(end_index)
            .ok()
            .and_then(|e| rest.get(e + PEM_END.len() - 1..))
            .unwrap_or_default();
        let (_, rest, _) = get_line(after);
        return (Some(block), rest);
    }
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `base64.StdEncoding.Decode` (padded, `\r` and `\n` ignored, non-strict trailing bits):
/// `None` where Go returns a `CorruptInputError`.
pub fn std_base64_decode(src: &[u8]) -> Option<Vec<u8>> {
    let src: Vec<u8> = src
        .iter()
        .copied()
        .filter(|&c| c != b'\r' && c != b'\n')
        .collect();
    let mut out = Vec::with_capacity(src.len() / 4 * 3);
    let mut chunks = src.chunks(4).peekable();
    while let Some(q) = chunks.next() {
        let last = chunks.peek().is_none();
        if q.len() < 4 {
            return None;
        }
        let pads = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pads > 2 || (pads > 0 && !last) {
            return None;
        }
        let mut v = [0u8; 4];
        for (i, &c) in q.iter().enumerate().take(4 - pads) {
            *v.get_mut(i)? = b64_value(c)?;
        }
        let [a, b, c, d] = v;
        out.push((a << 2) | (b >> 4));
        if pads < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pads < 1 {
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_basic() {
        let (b, rest) = decode(b"junk\n-----BEGIN X-----\nAAEC\n-----END X-----\ntail");
        let b = b.unwrap_or_default();
        assert_eq!(b.type_, "X");
        assert_eq!(b.bytes, vec![0, 1, 2]);
        assert_eq!(rest, b"tail");
        assert_eq!(std_base64_decode(b"QQ=="), Some(b"A".to_vec()));
        assert_eq!(std_base64_decode(b"QQ="), None);
    }
}
