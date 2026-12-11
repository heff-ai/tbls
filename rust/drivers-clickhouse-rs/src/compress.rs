//! ClickHouse's compressed-block framing (ch-go `compress`): a 16-byte CityHash128 (v1.0.2)
//! checksum, a method byte, the compressed size (with the 9-byte header) and the data size,
//! then the payload. Reading: LZ4 (and LZ4HC), ZSTD (`ruzstd`) and none, with ch-go's
//! error texts; writing: LZ4.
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

fn bad(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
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
    let corrupt = || bad("uncompress: lz4: invalid source or destination buffer too short");
    let mut out: Vec<u8> = Vec::with_capacity(size);
    let mut i = 0usize;
    let byte = |i: &mut usize| -> Result<u8> {
        let b = *src.get(*i).ok_or_else(corrupt)?;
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
        let end = i.checked_add(lit).ok_or_else(corrupt)?;
        out.extend_from_slice(src.get(i..end).ok_or_else(corrupt)?);
        i = end;
        if i == src.len() {
            break;
        }
        let off = usize::from(byte(&mut i)?) | (usize::from(byte(&mut i)?) << 8);
        if off == 0 || off > out.len() {
            return Err(corrupt());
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
            return Err(corrupt());
        }
        let start = out.len() - off;
        for k in 0..len {
            let b = *out.get(start + k).ok_or_else(corrupt)?;
            out.push(b);
        }
    }
    if out.len() != size {
        return Err(bad(format!(
            "unexpected uncompressed data size: {} (actual) != {size} (got in header)",
            out.len()
        )));
    }
    Ok(out)
}

/// Read one compressed frame from `r` and return its data (ch-go `Reader.readBlock`).
pub(crate) fn read_frame(r: &mut dyn FnMut(&mut [u8]) -> Result<()>) -> Result<Vec<u8>> {
    read_frame_inner(r).map_err(|e| match e {
        Error::Go(t) => bad(format!("read next block: {t}")),
        other => other,
    })
}

/// ch-go `Reader.readBlock`.
fn read_frame_inner(r: &mut dyn FnMut(&mut [u8]) -> Result<()>) -> Result<Vec<u8>> {
    let mut header = [0u8; HEADER];
    r(&mut header).map_err(|e| bad(format!("header: {e}")))?;
    let u32_at =
        |p: usize| u32::from_le_bytes([header[p], header[p + 1], header[p + 2], header[p + 3]]);
    // Go converts to int (64-bit) and subtracts the 9-byte header.
    let raw_size = i64::from(u32_at(17)) - 9;
    let data_size = i64::from(u32_at(21));
    let max = MAX_DATA as i64;
    if data_size > max {
        return Err(bad(format!("data size should be 0 < {data_size} < {max}")));
    }
    if raw_size < 0 || raw_size > max {
        return Err(bad(format!("raw size should be 0 < {raw_size} < {max}")));
    }
    let (raw_size, data_size) = (raw_size as usize, data_size as usize);
    let mut raw = header[CHECKSUM..].to_vec();
    raw.resize(9 + raw_size, 0);
    r(&mut raw[9..]).map_err(|e| bad(format!("read raw: {e}")))?;
    let (lo, hi) = ch128(&raw);
    let got_lo = u64::from_le_bytes(header[0..8].try_into().unwrap_or_default());
    let got_hi = u64::from_le_bytes(header[8..16].try_into().unwrap_or_default());
    if (lo, hi) != (got_lo, got_hi) {
        // CorruptedDataErr: city.U128 as 16 little-endian bytes in hex.
        let hex = |l: u64, h: u64| {
            let mut b = l.to_le_bytes().to_vec();
            b.extend_from_slice(&h.to_le_bytes());
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        };
        return Err(bad(format!(
            "mismatch: corrupted data: {} (actual), {} (reference), compressed size: {raw_size}, data size: {data_size}",
            hex(lo, hi),
            hex(got_lo, got_hi)
        )));
    }
    let payload = &raw[9..];
    match header[CHECKSUM] {
        METHOD_LZ4 => lz4_decode(payload, data_size),
        METHOD_NONE => {
            // copy(r.data, raw): the data is as long as the header says, zero-padded.
            let mut out = vec![0u8; data_size];
            let n = data_size.min(payload.len());
            out[..n].copy_from_slice(&payload[..n]);
            Ok(out)
        }
        METHOD_ZSTD => {
            let out = zstd_decode(payload)?;
            if out.len() != data_size {
                return Err(bad(format!(
                    "unexpected uncompressed data size: {} (actual) != {data_size} (got in header)",
                    out.len()
                )));
            }
            Ok(out)
        }
        m => Err(bad(format!("compression 0x{m:02x} not implemented"))),
    }
}

/// klauspost/compress `zstd.Decoder.DecodeAll` (every frame of the payload, skippable
/// frames skipped), with `ruzstd`.
fn zstd_decode(payload: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut rest)
            .map_err(|e| bad(format!("uncompress: {e}")))?;
        dec.read_to_end(&mut out)
            .map_err(|e| bad(format!("uncompress: {e}")))?;
    }
    Ok(out)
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
    fn zstd_frames() {
        // A frame of ruzstd's encoder around a block of the native protocol.
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
        let z = ruzstd::encoding::compress_to_vec(
            &data[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let mut f = vec![0u8; CHECKSUM];
        f.push(METHOD_ZSTD);
        f.extend_from_slice(&u32::try_from(z.len() + 9).unwrap_or(0).to_le_bytes());
        f.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
        f.extend_from_slice(&z);
        let (lo, hi) = ch128(&f[CHECKSUM..]);
        f[..8].copy_from_slice(&lo.to_le_bytes());
        f[8..16].copy_from_slice(&hi.to_le_bytes());
        let mut pos = 0;
        let mut rd = |buf: &mut [u8]| -> Result<()> {
            buf.copy_from_slice(&f[pos..pos + buf.len()]);
            pos += buf.len();
            Ok(())
        };
        assert_eq!(read_frame(&mut rd).ok(), Some(data));
    }

    #[test]
    fn lz4_matches() {
        // "abcabcabcabc" as literal "abc" + match(offset 3, len 9)
        let src = [0x35, b'a', b'b', b'c', 3, 0, 0x10, b'!'];
        assert_eq!(lz4_decode(&src, 13).ok(), Some(b"abcabcabcabc!".to_vec()));
    }
}
