//! The zip container excl writes with Go `archive/zip` (`zip.NewWriter` + `w.Create(name)`
//! for every file, then `w.Close()`), with Go 1.27's record layout: Deflate entries with a
//! data descriptor (flag 0x8), version 2.0, zero DOS time and date (`Create` leaves
//! `Modified` zero), no comments, no external attributes, and Zip64 where Go uses it (a
//! 24-byte data descriptor and version 4.5 past 4 GiB - 1, a Zip64 extra field in the
//! central directory when a size or offset reaches 4 GiB - 1, the Zip64 end records when
//! one did or there are 65,535 or more entries or the directory reaches 4 GiB - 1).
//!
//! Every byte is a function of the parts (ADR-028, D15): fixed member order, zero times,
//! and miniz_oxide (pure Rust, deterministic) instead of Go's `compress/flate`, so the
//! compressed bytes, compressed sizes and offsets differ from Go's; the uncompressed parts,
//! names, order, CRC-32s and every other header field are the same.

use schema_rs::{Error, Result};

const LEVEL: u8 = 6; // Go flate.DefaultCompression is level 6

/// `uint16max`, `uint32max` of `archive/zip`.
pub const UINT16MAX: u64 = (1 << 16) - 1;
pub const UINT32MAX: u64 = (1 << 32) - 1;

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

fn u64le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// `uint32(min(v, uint32max))`.
fn min32(v: u64) -> u32 {
    u32::try_from(v.min(UINT32MAX)).unwrap_or(u32::MAX)
}

/// Go `archive/zip` `detectUTF8`: the name needs the UTF-8 flag (0x800) when it holds a
/// rune below 0x20, above 0x7d or a backslash (it is valid UTF-8, being a `&str`).
fn needs_utf8_flag(name: &str) -> bool {
    name.chars()
        .any(|r| u32::from(r) < 0x20 || u32::from(r) > 0x7d || r == '\\')
}

/// One stored file, as the data descriptor and the central directory describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub crc: u32,
    pub compressed: u64,
    pub uncompressed: u64,
    /// Offset of the local file header.
    pub offset: u64,
}

impl Record {
    fn flags(&self) -> u16 {
        0x8 | if needs_utf8_flag(&self.name) {
            0x800
        } else {
            0
        }
    }

    /// Past 4 GiB - 1 the data descriptor is Zip64 and the entry needs version 4.5.
    fn big(&self) -> bool {
        self.compressed > UINT32MAX || self.uncompressed > UINT32MAX
    }
}

fn name_len(name: &str) -> Result<u16> {
    // CreateHeader refuses longer names.
    u16::try_from(name.len()).map_err(|_| Error::Go("zip: FileHeader.Name too long".into()))
}

/// The local file header `w.Create(name)` writes (sizes and CRC follow in the data
/// descriptor).
pub fn local_header(name: &str) -> Result<Vec<u8>> {
    let r = Record {
        name: name.to_string(),
        crc: 0,
        compressed: 0,
        uncompressed: 0,
        offset: 0,
    };
    let mut out = Vec::with_capacity(30 + name.len());
    u32le(&mut out, 0x0403_4b50);
    u16le(&mut out, 20); // ReaderVersion
    u16le(&mut out, r.flags());
    u16le(&mut out, 8); // Deflate
    u16le(&mut out, 0); // ModifiedTime
    u16le(&mut out, 0); // ModifiedDate
    u32le(&mut out, 0); // CRC32 (in the data descriptor)
    u32le(&mut out, 0); // CompressedSize
    u32le(&mut out, 0); // UncompressedSize
    u16le(&mut out, name_len(name)?);
    u16le(&mut out, 0); // extra length
    out.extend_from_slice(name.as_bytes());
    Ok(out)
}

/// `fileWriter.writeDataDescriptor`.
pub fn data_descriptor(r: &Record) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    u32le(&mut out, 0x0807_4b50);
    u32le(&mut out, r.crc);
    if r.big() {
        u64le(&mut out, r.compressed);
        u64le(&mut out, r.uncompressed);
    } else {
        u32le(&mut out, min32(r.compressed));
        u32le(&mut out, min32(r.uncompressed));
    }
    out
}

/// `Writer.Close`: the central directory starting at offset `start`, the Zip64 end
/// records when needed, and the end of central directory record.
pub fn central_directory(records: &[Record], start: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut used_zip64 = false;
    for r in records {
        let mut reader_version: u16 = if r.big() { 45 } else { 20 };
        let mut extra = Vec::new();
        if r.compressed >= UINT32MAX || r.uncompressed >= UINT32MAX || r.offset >= UINT32MAX {
            used_zip64 = true;
            reader_version = reader_version.max(45);
            let mut fields = Vec::new();
            if r.uncompressed >= UINT32MAX {
                u64le(&mut fields, r.uncompressed);
            }
            if r.compressed >= UINT32MAX {
                u64le(&mut fields, r.compressed);
            }
            if r.offset >= UINT32MAX {
                u64le(&mut fields, r.offset);
            }
            u16le(&mut extra, 0x0001); // zip64ExtraID
            u16le(&mut extra, u16::try_from(fields.len()).unwrap_or(0));
            extra.extend_from_slice(&fields);
        }
        u32le(&mut out, 0x0201_4b50);
        u16le(&mut out, 20); // CreatorVersion (FAT, 2.0)
        u16le(&mut out, reader_version);
        u16le(&mut out, r.flags());
        u16le(&mut out, 8);
        u16le(&mut out, 0);
        u16le(&mut out, 0);
        u32le(&mut out, r.crc);
        u32le(&mut out, min32(r.compressed));
        u32le(&mut out, min32(r.uncompressed));
        u16le(&mut out, name_len(&r.name)?);
        u16le(&mut out, u16::try_from(extra.len()).unwrap_or(0));
        u16le(&mut out, 0); // comment length
        u16le(&mut out, 0); // disk number start
        u16le(&mut out, 0); // internal attributes
        u32le(&mut out, 0); // external attributes
        u32le(&mut out, min32(r.offset));
        out.extend_from_slice(r.name.as_bytes());
        out.extend_from_slice(&extra);
    }
    let end = start + out.len() as u64;
    let records_n = records.len() as u64;
    let size = end - start;
    let offset = start;
    if used_zip64 || records_n >= UINT16MAX || size >= UINT32MAX || offset >= UINT32MAX {
        // zip64 end of central directory record
        u32le(&mut out, 0x0606_4b50);
        u64le(&mut out, 56 - 12);
        u16le(&mut out, 45); // version made by
        u16le(&mut out, 45); // version needed to extract
        u32le(&mut out, 0);
        u32le(&mut out, 0);
        u64le(&mut out, records_n);
        u64le(&mut out, records_n);
        u64le(&mut out, size);
        u64le(&mut out, offset);
        // zip64 end of central directory locator
        u32le(&mut out, 0x0706_4b50);
        u32le(&mut out, 0);
        u64le(&mut out, end);
        u32le(&mut out, 1);
    }
    let records16 = u16::try_from(records_n.min(UINT16MAX)).unwrap_or(u16::MAX);
    u32le(&mut out, 0x0605_4b50);
    u16le(&mut out, 0); // number of this disk
    u16le(&mut out, 0); // disk with the central directory
    u16le(&mut out, records16);
    u16le(&mut out, records16);
    u32le(&mut out, min32(size));
    u32le(&mut out, min32(offset));
    u16le(&mut out, 0); // comment length
    Ok(out)
}

/// Write `files` (name, uncompressed bytes) in order.
pub fn write(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut records = Vec::with_capacity(files.len());
    for (name, data) in files {
        let offset = out.len() as u64;
        out.extend_from_slice(&local_header(name)?);
        let compressed = miniz_oxide::deflate::compress_to_vec(data, LEVEL);
        out.extend_from_slice(&compressed);
        let r = Record {
            name: name.clone(),
            crc: crc32(data),
            compressed: compressed.len() as u64,
            uncompressed: data.len() as u64,
            offset,
        };
        out.extend_from_slice(&data_descriptor(&r));
        records.push(r);
    }
    let start = out.len() as u64;
    out.extend_from_slice(&central_directory(&records, start)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc() {
        assert_eq!(super::crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(super::crc32(b""), 0);
    }

    #[test]
    fn utf8_flag_like_go() {
        assert!(!super::needs_utf8_flag("xl/worksheets/sheet1.xml"));
        assert!(!super::needs_utf8_flag("[Content_Types].xml"));
        assert!(super::needs_utf8_flag("a~b"));
        assert!(super::needs_utf8_flag("a\\b"));
        assert!(super::needs_utf8_flag("\u{e9}"));
        assert!(!super::needs_utf8_flag("a}b"));
    }
}
