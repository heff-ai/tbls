//! lib/pq `readBuf` (`buf.go`): reads of a backend message with Go's failures. A message that
//! is shorter than what lib/pq reads from it makes Go panic (a slice or index out of range,
//! or `pq: invalid message format; expected string terminator`); the panic value is returned
//! as `Err(text)` and the caller ends like Go (ADR-024: `panic: <text>`, exit 2).

/// The body of one message as lib/pq holds it: messages up to 512 bytes live in the
/// connection's `scratch [512]byte` (capacity 512), longer ones in a slice of their size.
#[derive(Debug, Clone)]
pub(crate) struct ReadBuf<'a> {
    b: &'a [u8],
    pos: usize,
    cap: usize,
}

/// lib/pq's `conn.scratch` size.
pub const SCRATCH: usize = 512;

impl<'a> ReadBuf<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        let cap = if b.len() <= SCRATCH { SCRATCH } else { b.len() };
        ReadBuf { b, pos: 0, cap }
    }

    pub(crate) fn len(&self) -> usize {
        self.b.len() - self.pos
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.b[self.pos..]
    }

    /// `binary.BigEndian.Uint32(*b)`: Go checks `b[3]` first.
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        if self.len() < N {
            return Err(format!(
                "runtime error: index out of range [{}] with length {}",
                N - 1,
                self.len()
            ));
        }
        let mut a = [0u8; N];
        a.copy_from_slice(&self.b[self.pos..self.pos + N]);
        self.pos += N;
        Ok(a)
    }

    /// `int(int32(...))`.
    pub(crate) fn int32(&mut self) -> Result<i32, String> {
        self.fixed::<4>().map(i32::from_be_bytes)
    }

    /// `oid.Oid(...)`.
    pub(crate) fn oid(&mut self) -> Result<u32, String> {
        self.fixed::<4>().map(u32::from_be_bytes)
    }

    /// An unsigned 16-bit integer (sic, lib/pq's `int16`).
    pub(crate) fn int16(&mut self) -> Result<usize, String> {
        self.fixed::<2>()
            .map(|a| usize::from(u16::from_be_bytes(a)))
    }

    /// `string()`: up to the NUL terminator.
    pub(crate) fn string(&mut self) -> Result<&'a [u8], String> {
        let rest = self.rest();
        match rest.iter().position(|&c| c == 0) {
            Some(i) => {
                self.pos += i + 1;
                Ok(&rest[..i])
            }
            None => Err("pq: invalid message format; expected string terminator".into()),
        }
    }

    /// `next(n)`: `v = (*b)[:n]; *b = (*b)[n:]`.
    pub(crate) fn next(&mut self, n: i64) -> Result<&'a [u8], String> {
        if n < 0 {
            return Err(format!("runtime error: slice bounds out of range [:{n}]"));
        }
        let cap = self.cap - self.pos;
        let n_u = usize::try_from(n).unwrap_or(usize::MAX);
        if n_u > cap {
            return Err(format!(
                "runtime error: slice bounds out of range [:{n}] with capacity {cap}"
            ));
        }
        if n_u > self.len() {
            return Err(format!(
                "runtime error: slice bounds out of range [{n}:{}]",
                self.len()
            ));
        }
        let v = &self.b[self.pos..self.pos + n_u];
        self.pos += n_u;
        Ok(v)
    }

    /// `byte()`: `next(1)[0]`.
    pub(crate) fn byte(&mut self) -> Result<u8, String> {
        Ok(self.next(1)?[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panics_like_go() {
        let mut b = ReadBuf::new(b"\x00\x01ab");
        assert_eq!(b.int16(), Ok(1));
        assert_eq!(
            b.int32(),
            Err("runtime error: index out of range [3] with length 2".into())
        );
        assert_eq!(
            b.string(),
            Err("pq: invalid message format; expected string terminator".into())
        );
        assert_eq!(
            b.next(3),
            Err("runtime error: slice bounds out of range [3:2]".into())
        );
        assert_eq!(
            b.next(600),
            Err("runtime error: slice bounds out of range [:600] with capacity 510".into())
        );
        assert_eq!(
            b.next(-2),
            Err("runtime error: slice bounds out of range [:-2]".into())
        );
        assert_eq!(b.next(2), Ok(&b"ab"[..]));
    }
}
