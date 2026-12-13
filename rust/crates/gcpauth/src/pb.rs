//! Minimal protocol buffers (proto3 wire format) for the S2A and ALTS handshaker messages.

/// A message being encoded (fields in the order they are added, as protoc-gen-go writes
/// them: by field number).
#[derive(Debug, Default, Clone)]
pub struct Enc(pub Vec<u8>);

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

impl Enc {
    pub fn new() -> Enc {
        Enc(Vec::new())
    }
    /// A varint field (skipped when zero, as proto3 does for scalars).
    pub fn uint(mut self, field: u32, v: u64) -> Enc {
        if v != 0 {
            varint(&mut self.0, u64::from(field) << 3);
            varint(&mut self.0, v);
        }
        self
    }
    /// A length-delimited field that is always written (oneof members, repeated elements,
    /// sub-messages).
    pub fn bytes_always(mut self, field: u32, b: &[u8]) -> Enc {
        varint(&mut self.0, (u64::from(field) << 3) | 2);
        varint(&mut self.0, b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }
    /// A proto3 `bytes`/`string` scalar (skipped when empty).
    pub fn bytes(self, field: u32, b: &[u8]) -> Enc {
        if b.is_empty() {
            return self;
        }
        self.bytes_always(field, b)
    }
    pub fn msg(self, field: u32, m: &Enc) -> Enc {
        self.bytes_always(field, &m.0)
    }
}

/// A decoded field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed64(u64),
    Fixed32(u32),
}

/// The fields of a message, in wire order; Err on malformed input.
pub fn fields(mut b: &[u8]) -> Result<Vec<(u32, Val<'_>)>, String> {
    fn rd(b: &mut &[u8]) -> Result<u64, String> {
        let mut v = 0u64;
        for i in 0..10 {
            let (&c, rest) = b.split_first().ok_or("proto: unexpected EOF")?;
            *b = rest;
            v |= u64::from(c & 0x7f) << (7 * i);
            if c < 0x80 {
                return Ok(v);
            }
        }
        Err("proto: integer overflow".into())
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        let key = rd(&mut b)?;
        let field = u32::try_from(key >> 3).map_err(|_| "proto: bad field number")?;
        if field == 0 {
            return Err("proto: invalid field number".into());
        }
        let v = match key & 7 {
            0 => Val::Varint(rd(&mut b)?),
            1 => {
                let (x, rest) = b.split_at_checked(8).ok_or("proto: unexpected EOF")?;
                b = rest;
                Val::Fixed64(u64::from_le_bytes(x.try_into().map_err(|_| "proto")?))
            }
            2 => {
                let n = usize::try_from(rd(&mut b)?).map_err(|_| "proto: bad length")?;
                let (x, rest) = b.split_at_checked(n).ok_or("proto: unexpected EOF")?;
                b = rest;
                Val::Bytes(x)
            }
            5 => {
                let (x, rest) = b.split_at_checked(4).ok_or("proto: unexpected EOF")?;
                b = rest;
                Val::Fixed32(u32::from_le_bytes(x.try_into().map_err(|_| "proto")?))
            }
            _ => return Err("proto: cannot parse invalid wire-format data".into()),
        };
        out.push((field, v));
    }
    Ok(out)
}

/// Field accessors over [`fields`] (last occurrence wins for scalars, as Go's decoder).
pub struct Msg<'a>(pub Vec<(u32, Val<'a>)>);

impl<'a> Msg<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Msg<'a>, String> {
        Ok(Msg(fields(b)?))
    }
    pub fn uint(&self, f: u32) -> u64 {
        self.0
            .iter()
            .rev()
            .find_map(|(n, v)| match v {
                Val::Varint(x) if *n == f => Some(*x),
                _ => None,
            })
            .unwrap_or(0)
    }
    pub fn bytes(&self, f: u32) -> Option<&'a [u8]> {
        self.0.iter().rev().find_map(|(n, v)| match v {
            Val::Bytes(x) if *n == f => Some(*x),
            _ => None,
        })
    }
    pub fn string(&self, f: u32) -> String {
        String::from_utf8_lossy(self.bytes(f).unwrap_or_default()).into_owned()
    }
    pub fn all_bytes(&self, f: u32) -> Vec<&'a [u8]> {
        self.0
            .iter()
            .filter_map(|(n, v)| match v {
                Val::Bytes(x) if *n == f => Some(*x),
                _ => None,
            })
            .collect()
    }
    pub fn has(&self, f: u32) -> bool {
        self.0.iter().any(|(n, _)| *n == f)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let m = Enc::new()
            .uint(1, 300)
            .bytes(2, b"ab")
            .msg(3, &Enc::new().uint(1, 1));
        let p = Msg::parse(&m.0).unwrap();
        assert_eq!(p.uint(1), 300);
        assert_eq!(p.string(2), "ab");
        assert_eq!(Msg::parse(p.bytes(3).unwrap()).unwrap().uint(1), 1);
        assert!(fields(&[0x0a, 5, 1]).is_err());
    }
}
