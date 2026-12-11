//! Protocol Buffers wire format (encoding and decoding) for the few Spanner messages the
//! driver exchanges. Hand-written: no protoc, no build script, no generated code.
//!
//! Encoders write fields in the order Go's `proto.Marshal` (protobuf-go v1.36) writes them
//! for the generated structs (regular fields by number, then oneof members), so requests are
//! byte-identical to cloud.google.com/go/spanner's.

use crate::{Error, Result};

/// A protobuf message being written.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    fn key(&mut self, field: u32, wire: u8) {
        self.varint((u64::from(field) << 3) | u64::from(wire));
    }

    /// A varint field (int32/int64/uint/enum/bool), written even when zero.
    pub fn uint(&mut self, field: u32, v: u64) {
        self.key(field, 0);
        self.varint(v);
    }

    /// A length-delimited field (string, bytes, message), written even when empty.
    pub fn bytes(&mut self, field: u32, b: &[u8]) {
        self.key(field, 2);
        self.varint(b.len() as u64);
        self.buf.extend_from_slice(b);
    }

    /// A proto3 string field: omitted when empty.
    pub fn string_nonempty(&mut self, field: u32, s: &str) {
        if !s.is_empty() {
            self.bytes(field, s.as_bytes());
        }
    }

    /// A proto3 bool field: omitted when false.
    pub fn bool_true(&mut self, field: u32, v: bool) {
        if v {
            self.uint(field, 1);
        }
    }

    /// A proto3 int64 field: omitted when zero.
    pub fn int_nonzero(&mut self, field: u32, v: i64) {
        if v != 0 {
            self.uint(field, v as u64);
        }
    }
}

/// One decoded field value.
#[derive(Debug, Clone, Copy)]
pub enum Wire<'a> {
    Varint(u64),
    Fixed64([u8; 8]),
    Bytes(&'a [u8]),
    Fixed32([u8; 4]),
}

fn malformed(_what: &str) -> Error {
    unmarshal_error()
}

/// A response protobuf-go cannot parse: grpc-go's codec fails the RPC with Internal
/// `grpc: failed to unmarshal the received message: <protobuf-go error>`, which Spanner
/// returns as its error (the request id of the RPC is not known at this layer; the text of
/// protobuf-go's error for this input is its generic one).
pub(crate) fn unmarshal_error() -> Error {
    Error::Go(
        "spanner: code = \"Internal\", desc = \"grpc: failed to unmarshal the received message: proto: cannot parse invalid wire-format data\"".into(),
    )
}

/// Iterates over the fields of an encoded message.
pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }

    fn varint(&mut self) -> Result<u64> {
        let mut v: u64 = 0;
        for i in 0..10 {
            let (&c, rest) = self
                .b
                .split_first()
                .ok_or_else(|| malformed("truncated varint"))?;
            self.b = rest;
            v |= u64::from(c & 0x7f) << (7 * i);
            if c < 0x80 {
                return Ok(v);
            }
        }
        Err(malformed("varint overflow"))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.b.len() {
            return Err(malformed("truncated field"));
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }

    /// The next field: `(number, value)`, or None at the end.
    pub fn next_field(&mut self) -> Result<Option<(u32, Wire<'a>)>> {
        if self.b.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = u32::try_from(key >> 3).map_err(|_| malformed("field number"))?;
        if field == 0 {
            return Err(malformed("field number 0"));
        }
        let v = match key & 7 {
            0 => Wire::Varint(self.varint()?),
            1 => {
                let b = self.take(8)?;
                Wire::Fixed64(b.try_into().map_err(|_| malformed("fixed64"))?)
            }
            2 => {
                let n = usize::try_from(self.varint()?).map_err(|_| malformed("length"))?;
                Wire::Bytes(self.take(n)?)
            }
            5 => {
                let b = self.take(4)?;
                Wire::Fixed32(b.try_into().map_err(|_| malformed("fixed32"))?)
            }
            // Groups (3, 4) are not used by these messages.
            _ => return Err(malformed("unsupported wire type")),
        };
        Ok(Some((field, v)))
    }
}

/// A length-delimited field's bytes, or a wire-type mismatch.
pub fn as_bytes<'a>(w: Wire<'a>) -> Result<&'a [u8]> {
    match w {
        Wire::Bytes(b) => Ok(b),
        _ => Err(malformed("wire type mismatch (want length-delimited)")),
    }
}

/// A proto3 `string` field (protobuf-go rejects invalid UTF-8).
pub fn as_string(w: Wire<'_>) -> Result<String> {
    String::from_utf8(as_bytes(w)?.to_vec())
        .map_err(|_| malformed("invalid UTF-8 in a string field"))
}

pub fn as_varint(w: Wire<'_>) -> Result<u64> {
    match w {
        Wire::Varint(v) => Ok(v),
        _ => Err(malformed("wire type mismatch (want varint)")),
    }
}
