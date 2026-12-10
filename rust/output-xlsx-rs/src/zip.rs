//! The zip container excl writes with Go `archive/zip` (`zip.NewWriter` + `w.Create(name)`
//! for every file, then `w.Close()`), with the same record layout: Deflate entries with a
//! data descriptor (flag 0x8), version 2.0, zero DOS time and date (`Create` leaves
//! `Modified` zero), no extra fields, no comments, no external attributes, and no Zip64
//! records (refused past 4 GiB or 65535 entries, where Go would switch to Zip64).
//!
//! The deflate streams come from miniz_oxide (pure Rust) instead of Go's `compress/flate`,
//! so compressed bytes, compressed sizes and offsets differ from Go; the uncompressed parts,
//! names, order, CRC-32s and every other header field are the same.

use schema_rs::{Error, Result};

const LEVEL: u8 = 6; // Go flate.DefaultCompression is level 6

/// CRC-32 (IEEE), as `hash/crc32.ChecksumIEEE`.
pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = u32::try_from(i).unwrap_or(0);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    });
    let mut c = !0u32;
    for &b in data {
        c = table[usize::from((c as u8) ^ b)] ^ (c >> 8);
    }
    !c
}

fn u16le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn too_big() -> Error {
    Error::Unsupported("xlsx archive needs Zip64 records".into())
}

/// Go `archive/zip` `detectUTF8`: the name needs the UTF-8 flag (0x800) when it holds a
/// byte >= 0x80 (it is valid UTF-8, being a `&str`).
fn needs_utf8_flag(name: &str) -> bool {
    !name.is_ascii()
}

/// Write `files` (name, uncompressed bytes) in order.
pub fn write(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    struct Central {
        flags: u16,
        crc: u32,
        csize: u32,
        usize_: u32,
        offset: u32,
    }
    let mut out = Vec::new();
    let mut central = Vec::with_capacity(files.len());
    for (name, data) in files {
        let offset = u32::try_from(out.len()).map_err(|_| too_big())?;
        let flags: u16 = 0x8 | if needs_utf8_flag(name) { 0x800 } else { 0 };
        let name_len = u16::try_from(name.len()).map_err(|_| too_big())?;
        // local file header
        u32le(&mut out, 0x0403_4b50);
        u16le(&mut out, 20); // ReaderVersion
        u16le(&mut out, flags);
        u16le(&mut out, 8); // Deflate
        u16le(&mut out, 0); // ModifiedTime
        u16le(&mut out, 0); // ModifiedDate
        u32le(&mut out, 0); // CRC32 (in the data descriptor)
        u32le(&mut out, 0); // CompressedSize
        u32le(&mut out, 0); // UncompressedSize
        u16le(&mut out, name_len);
        u16le(&mut out, 0); // extra length
        out.extend_from_slice(name.as_bytes());
        let compressed = miniz_oxide::deflate::compress_to_vec(data, LEVEL);
        out.extend_from_slice(&compressed);
        let crc = crc32(data);
        let csize = u32::try_from(compressed.len()).map_err(|_| too_big())?;
        let usize_ = u32::try_from(data.len()).map_err(|_| too_big())?;
        if csize == u32::MAX || usize_ == u32::MAX || offset == u32::MAX {
            return Err(too_big());
        }
        // data descriptor
        u32le(&mut out, 0x0807_4b50);
        u32le(&mut out, crc);
        u32le(&mut out, csize);
        u32le(&mut out, usize_);
        central.push(Central {
            flags,
            crc,
            csize,
            usize_,
            offset,
        });
    }
    let cd_start = u32::try_from(out.len()).map_err(|_| too_big())?;
    for ((name, _), c) in files.iter().zip(&central) {
        u32le(&mut out, 0x0201_4b50);
        u16le(&mut out, 20); // CreatorVersion (FAT, 2.0)
        u16le(&mut out, 20); // ReaderVersion
        u16le(&mut out, c.flags);
        u16le(&mut out, 8);
        u16le(&mut out, 0);
        u16le(&mut out, 0);
        u32le(&mut out, c.crc);
        u32le(&mut out, c.csize);
        u32le(&mut out, c.usize_);
        u16le(&mut out, u16::try_from(name.len()).map_err(|_| too_big())?);
        u16le(&mut out, 0); // extra length
        u16le(&mut out, 0); // comment length
        u16le(&mut out, 0); // disk number start
        u16le(&mut out, 0); // internal attributes
        u32le(&mut out, 0); // external attributes
        u32le(&mut out, c.offset);
        out.extend_from_slice(name.as_bytes());
    }
    let cd_end = u32::try_from(out.len()).map_err(|_| too_big())?;
    let records = u16::try_from(files.len()).map_err(|_| too_big())?;
    if records == u16::MAX || cd_start == u32::MAX {
        return Err(too_big());
    }
    u32le(&mut out, 0x0605_4b50);
    u16le(&mut out, 0); // number of this disk
    u16le(&mut out, 0); // disk with the central directory
    u16le(&mut out, records);
    u16le(&mut out, records);
    u32le(&mut out, cd_end - cd_start);
    u32le(&mut out, cd_start);
    u16le(&mut out, 0); // comment length
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc() {
        assert_eq!(super::crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(super::crc32(b""), 0);
    }
}
