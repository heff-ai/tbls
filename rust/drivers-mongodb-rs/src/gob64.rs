//! Go `base64.StdEncoding.DecodeString` (padded, not strict; `\r` and `\n` are skipped), with
//! Go's `illegal base64 data at input byte N` errors (the decoder of datasource-github-rs).

fn decode_map(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn corrupt(at: usize) -> String {
    format!("illegal base64 data at input byte {at}")
}

/// `decodeQuantum`: (next index, decoded bytes, error).
fn decode_quantum(src: &[u8], mut si: usize) -> (usize, Vec<u8>, Option<String>) {
    let mut dbuf = [0u8; 4];
    let mut dlen = 4usize;
    let mut err = None;
    let mut j = 0usize;
    while j < 4 {
        let Some(&inp) = src.get(si) else {
            match j {
                0 => return (si, Vec::new(), None),
                // j == 1, or the padding character is required.
                _ => return (si, Vec::new(), Some(corrupt(si - j))),
            }
        };
        si += 1;
        if let Some(out) = decode_map(inp) {
            if let Some(d) = dbuf.get_mut(j) {
                *d = out;
            }
            j += 1;
            continue;
        }
        if inp == b'\n' || inp == b'\r' {
            continue;
        }
        if inp != b'=' {
            return (si, Vec::new(), Some(corrupt(si - 1)));
        }
        // Padding.
        match j {
            0 | 1 => return (si, Vec::new(), Some(corrupt(si - 1))),
            2 => {
                while matches!(src.get(si), Some(b'\n' | b'\r')) {
                    si += 1;
                }
                match src.get(si) {
                    None => return (si, Vec::new(), Some(corrupt(src.len()))),
                    Some(&c) if c != b'=' => return (si, Vec::new(), Some(corrupt(si - 1))),
                    Some(_) => si += 1,
                }
            }
            _ => {}
        }
        while matches!(src.get(si), Some(b'\n' | b'\r')) {
            si += 1;
        }
        if si < src.len() {
            err = Some(corrupt(si));
        }
        dlen = j;
        break;
    }
    let val = (u32::from(dbuf[0]) << 18)
        | (u32::from(dbuf[1]) << 12)
        | (u32::from(dbuf[2]) << 6)
        | u32::from(dbuf[3]);
    let bytes = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
    let out = bytes
        .get(..dlen.saturating_sub(1))
        .unwrap_or_default()
        .to_vec();
    (si, out, err)
}

/// `base64.StdEncoding.DecodeString(s)`: the bytes, or Go's error text.
pub fn std_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut si = 0;
    while si < s.len() {
        let (next, bytes, err) = decode_quantum(s, si);
        out.extend_from_slice(&bytes);
        if let Some(e) = err {
            return Err(e);
        }
        si = next;
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(std_decode(b"").unwrap(), b"");
        assert_eq!(std_decode(b"eyJhIjoxfQ==\n").unwrap(), br#"{"a":1}"#);
        assert_eq!(std_decode(b"eyJh\nIjox\r\nfQ==").unwrap(), br#"{"a":1}"#);
        assert_eq!(std_decode(b"QQ").unwrap_err(), corrupt(0));
        assert_eq!(std_decode(b"QUJD!").unwrap_err(), corrupt(4));
        assert_eq!(std_decode(b"QQ==QQ==").unwrap_err(), corrupt(4));
        assert_eq!(std_decode(b"QQ=").unwrap_err(), corrupt(3));
        assert_eq!(std_decode(b"Q===").unwrap_err(), corrupt(1));
        assert_eq!(std_decode(b"QUI=").unwrap(), b"AB");
    }
}
