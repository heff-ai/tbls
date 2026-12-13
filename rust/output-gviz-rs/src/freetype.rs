//! `github.com/beta/freetype` v0.0.1 `truetype.Parse` and `(*Font).Name`: the checks that
//! decide whether Go accepts an `er.font` TrueType file (or lists a system font), with Go's
//! error messages, and Go's panics where it indexes or slices out of range (recorded with
//! `godiag::crash`: Go's first line, exit 2, D7).
//!
//! Go reads the file with `os.ReadFile`, whose buffer has spare capacity (size + 1, at least
//! 512 bytes, zeroed): a table slice `ttf[off:end]` keeps that capacity, so re-slicing a table
//! past its length reads the bytes after it (and zeros past the file) before Go panics.

use crate::gostd::go_err;
use schema_rs::{Error, Result};

/// A table as Go slices it: `file[off..off + len]` with `file`'s capacity behind it.
#[derive(Clone, Copy, Default)]
struct Tbl<'a> {
    file: &'a [u8],
    off: usize,
    len: usize,
}

impl<'a> Tbl<'a> {
    fn bytes(&self) -> &'a [u8] {
        self.file
            .get(self.off..self.off + self.len)
            .unwrap_or_default()
    }

    /// `cap(t)`: the read buffer's capacity from the table's start.
    fn cap(&self) -> usize {
        read_file_cap(self.file.len()) - self.off
    }

    /// Byte `i` of `t[:cap(t)]` (zero past the file, inside the buffer's capacity).
    fn at_cap(&self, i: usize) -> u8 {
        self.file.get(self.off + i).copied().unwrap_or(0)
    }
}

/// `os.ReadFile`'s buffer capacity for a file of `len` bytes.
fn read_file_cap(len: usize) -> usize {
    (len + 1).max(512)
}

fn index_panic(i: usize, len: usize) -> Error {
    Error::Unsupported(godiag::crash::index_out_of_range(i, len))
}

/// freetype's `u16(b, i)`: `b[i]` then `b[i+1]`, each bounds-checked in that order.
fn u16_at(b: &[u8], i: usize) -> Result<u16> {
    match (b.get(i), b.get(i + 1)) {
        (Some(&x), Some(&y)) => Ok(u16::from_be_bytes([x, y])),
        (None, _) => Err(index_panic(i, b.len())),
        (Some(_), None) => Err(index_panic(i + 1, b.len())),
    }
}

/// freetype's `u32(b, i)`.
fn u32_at(b: &[u8], i: usize) -> Result<u32> {
    let mut v = [0u8; 4];
    for (k, x) in v.iter_mut().enumerate() {
        *x = *b.get(i + k).ok_or_else(|| index_panic(i + k, b.len()))?;
    }
    Ok(u32::from_be_bytes(v))
}

fn format_error(m: &str) -> Error {
    go_err(format!("freetype: invalid TrueType format: {m}"))
}

fn unsupported_feature(m: &str) -> Error {
    go_err(format!("freetype: unsupported TrueType feature: {m}"))
}

#[derive(Default)]
struct Tables<'a> {
    cmap: Tbl<'a>,
    head: Tbl<'a>,
    hhea: Tbl<'a>,
    hmtx: Tbl<'a>,
    kern: Tbl<'a>,
    maxp: Tbl<'a>,
    name: Tbl<'a>,
}

/// `truetype.Parse(ttf)`: whether Go accepts the font (the first of a collection).
pub(crate) fn parse(ttf: &[u8]) -> Result<()> {
    let t = tables(ttf, 0)?;
    // parseHead
    let head = t.head.bytes();
    if head.len() != 54 {
        return Err(format_error(&format!("bad head length: {}", head.len())));
    }
    let loca = u16_at(head, 50)?;
    if loca > 1 {
        return Err(format_error(&format!("bad indexToLocFormat: {loca}")));
    }
    // parseMaxp
    let maxp = t.maxp.bytes();
    if maxp.len() != 32 {
        return Err(format_error(&format!("bad maxp length: {}", maxp.len())));
    }
    let n_glyph = i64::from(u16_at(maxp, 4)?);
    parse_cmap(t.cmap)?;
    // parseKern
    let kern = t.kern.bytes();
    if !kern.is_empty() {
        if kern.len() < 18 {
            return Err(format_error("kern data too short"));
        }
        let version = u16_at(kern, 0)?;
        if version != 0 {
            return Err(unsupported_feature(&format!("kern version: {version}")));
        }
        if u16_at(kern, 2)? == 0 {
            return Err(unsupported_feature("kern nTables: 0"));
        }
        let length = i64::from(u16_at(kern, 6)?);
        let coverage = u16_at(kern, 8)?;
        if coverage != 0x0001 {
            return Err(unsupported_feature(&format!(
                "kern coverage: 0x{coverage:04x}"
            )));
        }
        let n_kern = i64::from(u16_at(kern, 10)?);
        if 6 * n_kern != length - 14 {
            return Err(format_error("bad kern table length"));
        }
    }
    // parseHhea
    let hhea = t.hhea.bytes();
    if hhea.len() != 36 {
        return Err(format_error(&format!("bad hhea length: {}", hhea.len())));
    }
    let n_hmetric = i64::from(u16_at(hhea, 34)?);
    let hmtx_len = t.hmtx.bytes().len();
    if 4 * n_hmetric + 2 * (n_glyph - n_hmetric) != hmtx_len as i64 {
        return Err(format_error(&format!("bad hmtx length: {hmtx_len}")));
    }
    Ok(())
}

fn tables(ttf: &[u8], offset: usize) -> Result<Tables<'_>> {
    if ttf.len() < offset + 12 {
        return Err(format_error("TTF data is too short"));
    }
    let magic = u32_at(ttf, offset)?;
    let mut off = offset + 4;
    match magic {
        0x0001_0000 => {}
        0x7474_6366 => {
            if offset != 0 {
                return Err(format_error("recursive TTC"));
            }
            let v = u32_at(ttf, off)?;
            off += 4;
            if v != 0x0001_0000 && v != 0x0002_0000 {
                return Err(format_error("bad TTC version"));
            }
            // int(u32(...)): 64-bit, never negative.
            let num = i64::from(u32_at(ttf, off)?);
            off += 4;
            if num <= 0 {
                return Err(format_error("bad number of TTC fonts"));
            }
            if (ttf.len() as i64 - off as i64) / 4 < num {
                return Err(format_error("TTC offset table is too short"));
            }
            let first = i64::from(u32_at(ttf, off)?);
            if first <= 0 || first > ttf.len() as i64 {
                return Err(format_error("bad TTC offset"));
            }
            return tables(ttf, first as usize);
        }
        _ => return Err(format_error("bad TTF version")),
    }
    let n = usize::from(u16_at(ttf, off)?);
    off += 8;
    if ttf.len() < 16 * n + off {
        return Err(format_error("TTF data is too short"));
    }
    let mut t = Tables::default();
    for i in 0..n {
        let x = 16 * i + off;
        let tag = ttf.get(x..x + 4).unwrap_or_default();
        let slot = match tag {
            b"cmap" => &mut t.cmap,
            b"head" => &mut t.head,
            b"hhea" => &mut t.hhea,
            b"hmtx" => &mut t.hmtx,
            b"kern" => &mut t.kern,
            b"maxp" => &mut t.maxp,
            b"name" => &mut t.name,
            b"cvt " | b"fpgm" | b"glyf" | b"hdmx" | b"loca" | b"OS/2" | b"prep" | b"vmtx" => {
                read_table(ttf, x)?;
                continue;
            }
            _ => continue,
        };
        *slot = read_table(ttf, x)?;
    }
    Ok(t)
}

fn read_table(ttf: &[u8], x: usize) -> Result<Tbl<'_>> {
    let offset = u32_at(ttf, x + 8)?;
    let length = u32_at(ttf, x + 12)?;
    // Go converts to int (64-bit): never negative.
    let end = u64::from(offset) + u64::from(length);
    if end > ttf.len() as u64 {
        return Err(format_error(&format!(
            "offset + length too large: {}",
            offset.wrapping_add(length)
        )));
    }
    Ok(Tbl {
        file: ttf,
        off: offset as usize,
        len: length as usize,
    })
}

/// `parseSubtables`: the best Unicode, else Microsoft, record among those `pred` accepts.
fn parse_subtables(
    table: &[u8],
    name: &str,
    mut offset: usize,
    size: usize,
    pred: impl Fn(&[u8]) -> Result<bool>,
) -> Result<(usize, u32)> {
    if table.len() < 4 {
        return Err(format_error(&format!("{name} too short")));
    }
    let n = usize::from(u16_at(table, 2)?);
    if table.len() < size * n + offset {
        return Err(format_error(&format!("{name} too short")));
    }
    let mut best = None;
    for _ in 0..n {
        if pred(table.get(offset..).unwrap_or_default())? {
            let pid_psid = u32_at(table, offset)?;
            if pid_psid == 0x0000_0003 || pid_psid == 0x0000_0004 {
                best = Some((offset, pid_psid >> 16));
                break;
            } else if pid_psid == 0x0003_0000 || pid_psid == 0x0003_0001 || pid_psid == 0x0003_000a
            {
                best = Some((offset, pid_psid >> 16));
            }
        }
        offset += size;
    }
    best.ok_or_else(|| unsupported_feature(&format!("{name} encoding")))
}

fn parse_cmap(t: Tbl<'_>) -> Result<()> {
    let cmap = t.bytes();
    let (sub, _) = parse_subtables(cmap, "cmap", 4, 8, |_| Ok(true))?;
    let offset = i64::from(u32_at(cmap, sub + 4)?);
    if offset <= 0 || offset > cmap.len() as i64 {
        return Err(format_error("bad cmap offset"));
    }
    let mut offset = offset as usize;
    match u16_at(cmap, offset)? {
        4 => {
            let language = u16_at(cmap, offset + 4)?;
            if language != 0 {
                return Err(unsupported_feature(&format!("language: {language}")));
            }
            let seg_count_x2 = usize::from(u16_at(cmap, offset + 6)?);
            if seg_count_x2 % 2 == 1 {
                return Err(format_error(&format!("bad segCountX2: {seg_count_x2}")));
            }
            let seg_count = seg_count_x2 / 2;
            offset += 14;
            // end, (pad), start, delta and offset arrays, read in that order.
            for array in 0..4 {
                if array == 1 {
                    offset += 2;
                }
                for _ in 0..seg_count {
                    u16_at(cmap, offset)?;
                    offset += 2;
                }
            }
            // f.cmapIndexes = f.cmap[offset:] (past the table only with no segments).
            if offset > cmap.len() {
                return Err(Error::Unsupported(godiag::crash::slice_bounds(format!(
                    "[{offset}:{}]",
                    cmap.len()
                ))));
            }
            Ok(())
        }
        12 => {
            if u16_at(cmap, offset + 2)? != 0 {
                // fmt.Sprintf("cmap format: % x", f.cmap[offset:offset+4]): the slice may
                // reach past the table into the buffer's capacity.
                if offset + 4 > t.cap() {
                    return Err(Error::Unsupported(godiag::crash::slice_bounds(format!(
                        "[:{}] with capacity {}",
                        offset + 4,
                        t.cap()
                    ))));
                }
                let b: Vec<u8> = (offset..offset + 4).map(|i| t.at_cap(i)).collect();
                return Err(format_error(&format!(
                    "cmap format: {:02x} {:02x} {:02x} {:02x}",
                    b[0], b[1], b[2], b[3]
                )));
            }
            let length = u32_at(cmap, offset + 4)?;
            let language = u32_at(cmap, offset + 8)?;
            if language != 0 {
                return Err(unsupported_feature(&format!("language: {language}")));
            }
            let groups = u32_at(cmap, offset + 12)?;
            if length != groups.wrapping_mul(12).wrapping_add(16) {
                return Err(format_error("inconsistent cmap length"));
            }
            offset += 16;
            for _ in 0..groups {
                u32_at(cmap, offset)?;
                u32_at(cmap, offset + 4)?;
                u32_at(cmap, offset + 8)?;
                offset += 12;
            }
            Ok(())
        }
        f => Err(unsupported_feature(&format!("cmap format: {f}"))),
    }
}

/// `(*truetype.Font).Name(id)` of a font [`parse`] accepted: "" when the name table has no
/// usable record (Go panics where it reads out of range).
pub(crate) fn name(ttf: &[u8], id: u16) -> Result<String> {
    let t = tables(ttf, 0)?;
    let name = t.name.bytes();
    let pred = |b: &[u8]| u16_at(b, 6).map(|v| v == id);
    let (x, pid) = match parse_subtables(name, "name", 6, 12, pred) {
        Ok(v) => v,
        Err(e @ Error::Unsupported(_)) => return Err(e),
        Err(_) => return Ok(String::new()),
    };
    // uint16 arithmetic, as Go computes it.
    let offset = u16_at(name, 4)?.wrapping_add(u16_at(name, x + 10)?);
    let length = u16_at(name, x + 8)?;
    let end = offset.wrapping_add(length);
    let (lo, hi) = (usize::from(offset), usize::from(end));
    if hi > t.name.cap() {
        return Err(Error::Unsupported(godiag::crash::slice_bounds(format!(
            "[:{hi}] with capacity {}",
            t.name.cap()
        ))));
    }
    if lo > hi {
        return Err(Error::Unsupported(godiag::crash::slice_bounds(format!(
            "[{lo}:{hi}]"
        ))));
    }
    let src: Vec<u8> = (lo..hi).map(|i| t.name.at_cap(i)).collect();
    if pid != 1 {
        // UTF-16: each code unit decoded on its own (a surrogate half is U+FFFD).
        if !src.len().is_multiple_of(2) {
            return Ok(String::new());
        }
        return Ok(src
            .chunks(2)
            .map(|c| {
                char::from_u32(u32::from(u16::from_be_bytes([c[0], c[1]]))).unwrap_or('\u{FFFD}')
            })
            .collect());
    }
    // Macintosh: printable ASCII, else '?'.
    Ok(src
        .iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                char::from(c)
            } else {
                '?'
            }
        })
        .collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn errors() {
        assert_eq!(
            parse(b"short").err().map(|e| e.to_string()),
            Some("freetype: invalid TrueType format: TTF data is too short".into())
        );
        assert_eq!(
            parse(b"OTTO\0\0\0\0\0\0\0\0\0\0")
                .err()
                .map(|e| e.to_string()),
            Some("freetype: invalid TrueType format: bad TTF version".into())
        );
    }

    #[test]
    fn go_reads_in_order() {
        assert_eq!(u16_at(&[1, 2], 0).ok(), Some(0x0102));
        assert!(matches!(u32_at(&[1, 2, 3, 4], 0), Ok(0x0102_0304)));
        assert_eq!(read_file_cap(10), 512);
        assert_eq!(read_file_cap(1000), 1001);
    }
}
