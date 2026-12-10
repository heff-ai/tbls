//! ClickHouse's compressed-block framing (ch-go `compress`): a 16-byte CityHash128 (v1.0.2)
//! checksum, a method byte, the compressed size (with the 9-byte header) and the data size,
//! then the payload. Reading: LZ4 and none (ZSTD is `Unsupported`); writing: LZ4.
//!
//! The LZ4 blocks written are valid but literal-only, so their bytes differ from
//! pierrec/lz4's; the server decodes either the same way (only the client's empty data
//! block is ever compressed).

use schema_rs::{Error, Result};

const CHECKSUM: usize = 16;
const HEADER: usize = CHECKSUM + 9;
const MAX_DATA: usize = 128 * 1024 * 1024;

const METHOD_NONE: u8 = 0x02;
const METHOD_LZ4: u8 = 0x82;
const METHOD_ZSTD: u8 = 0x90;

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// `city.CH128` as (low, high).
fn ch128(data: &[u8]) -> (u64, u64) {
    let h = cityhash_rs::cityhash_102_128(data);
    #[allow(clippy::cast_possible_truncation)]
    ((h >> 64) as u64, h as u64)
}

/// One compressed frame around `data` (ch-go `Writer.Compress`, LZ4 method).
pub(crate) fn frame_lz4(data: &[u8]) -> Vec<u8> {
    let payload = lz4_literals(data);
    let mut out = vec![0u8; CHECKSUM];
    out.push(METHOD_LZ4);
    let raw = u32::try_from(payload.len() + 9).unwrap_or(u32::MAX);
    out.extend_from_slice(&raw.to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&payload);
    let (lo, hi) = ch128(&out[CHECKSUM..]);
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

/// An LZ4 block holding `data` as one run of literals.
fn lz4_literals(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 255 + 2);
    let n = data.len();
    if n < 15 {
        out.push(u8::try_from(n << 4).unwrap_or(0));
    } else {
        out.push(0xf0);
        let mut rest = n - 15;
        while rest >= 255 {
            out.push(255);
            rest -= 255;
        }
        out.push(u8::try_from(rest).unwrap_or(0));
    }
    out.extend_from_slice(data);
    out
}

/// LZ4 block decompression into exactly `size` bytes.
fn lz4_decode(src: &[u8], size: usize) -> Result<Vec<u8>> {
    let bad = || unsupported("LZ4: corrupt block");
    let mut out: Vec<u8> = Vec::with_capacity(size);
    let mut i = 0usize;
    let byte = |i: &mut usize| -> Result<u8> {
        let b = *src.get(*i).ok_or_else(bad)?;
        *i += 1;
        Ok(b)
    };
    loop {
        let token = byte(&mut i)?;
        let mut lit = usize::from(token >> 4);
        if lit == 15 {
            loop {
                let b = byte(&mut i)?;
                lit += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        let end = i.checked_add(lit).ok_or_else(bad)?;
        out.extend_from_slice(src.get(i..end).ok_or_else(bad)?);
        i = end;
        if i == src.len() {
            break;
        }
        let off = usize::from(byte(&mut i)?) | (usize::from(byte(&mut i)?) << 8);
        if off == 0 || off > out.len() {
            return Err(bad());
        }
        let mut len = usize::from(token & 0x0f);
        if len == 15 {
            loop {
                let b = byte(&mut i)?;
                len += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        len += 4;
        if out.len() + len > size {
            return Err(bad());
        }
        let start = out.len() - off;
        for k in 0..len {
            let b = *out.get(start + k).ok_or_else(bad)?;
            out.push(b);
        }
    }
    if out.len() != size {
        return Err(unsupported(format!(
            "unexpected uncompressed data size: {} (actual) != {size} (got in header)",
            out.len()
        )));
    }
    Ok(out)
}

/// Read one compressed frame from `r` and return its data (ch-go `Reader.readBlock`).
pub(crate) fn read_frame(r: &mut dyn FnMut(&mut [u8]) -> Result<()>) -> Result<Vec<u8>> {
    let mut header = [0u8; HEADER];
    r(&mut header)?;
    let u32_at = |p: usize| {
        u32::from_le_bytes([header[p], header[p + 1], header[p + 2], header[p + 3]]) as usize
    };
    let raw_size = u32_at(17)
        .checked_sub(9)
        .ok_or_else(|| unsupported("compressed frame: raw size"))?;
    let data_size = u32_at(21);
    if data_size > MAX_DATA || raw_size > MAX_DATA {
        return Err(unsupported("compressed frame too big"));
    }
    let mut raw = header[CHECKSUM..].to_vec();
    raw.resize(9 + raw_size, 0);
    r(&mut raw[9..])?;
    let (lo, hi) = ch128(&raw);
    let got_lo = u64::from_le_bytes(header[0..8].try_into().unwrap_or_default());
    let got_hi = u64::from_le_bytes(header[8..16].try_into().unwrap_or_default());
    if (lo, hi) != (got_lo, got_hi) {
        return Err(unsupported("compressed frame: checksum mismatch"));
    }
    let payload = &raw[9..];
    match header[CHECKSUM] {
        METHOD_LZ4 => lz4_decode(payload, data_size),
        METHOD_NONE => {
            if payload.len() < data_size {
                return Err(unsupported("compressed frame: short payload"));
            }
            Ok(payload[..data_size].to_vec())
        }
        METHOD_ZSTD => Err(unsupported("ZSTD-compressed blocks are not ported")),
        m => Err(unsupported(format!(
            "compression 0x{m:02x} not implemented"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_round_trip() {
        for n in [0usize, 1, 14, 15, 16, 270, 300, 1000] {
            let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let f = frame_lz4(&data);
            let mut pos = 0;
            let mut rd = |buf: &mut [u8]| -> Result<()> {
                buf.copy_from_slice(&f[pos..pos + buf.len()]);
                pos += buf.len();
                Ok(())
            };
            assert_eq!(read_frame(&mut rd).ok(), Some(data));
        }
    }

    #[test]
    fn lz4_matches() {
        // "abcabcabcabc" as literal "abc" + match(offset 3, len 9)
        let src = [0x35, b'a', b'b', b'c', 3, 0, 0x10, b'!'];
        assert_eq!(lz4_decode(&src, 13).ok(), Some(b"abcabcabcabc!".to_vec()));
    }
}
