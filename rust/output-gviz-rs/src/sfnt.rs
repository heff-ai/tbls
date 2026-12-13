//! golang.org/x/image v0.48.0 `font/sfnt`: `Parse` (what Go's `getFaceFunc` and ffff's
//! `listFonts` call for a `.otf` file) and `(*Font).Name`, with Go's error messages.
//!
//! Ported checks, in Go's order: the table directory (`initializeTables`), `head`, `maxp`,
//! the glyph data (`loca`, or the color-bitmap `CBLC` case), `cmap` (subtable choice and the
//! format 0/4/6/12 headers), `kern`, the `GPOS` header, `hhea`, `hmtx`, `OS/2`, `post`, and,
//! for a font without `OS/2` version 2 (`initOS2VersionBelow2`), the glyph lookup of `x` and
//! `H` with the bounds of their glyph data.
//!
//! Not ported (the font is accepted where Go may still refuse malformed data): the CFF
//! dictionaries of an `OTTO` font are checked with ttf-parser's CFF parser (Go's message for a
//! table it refuses is `sfnt: invalid CFF table`), the `GPOS` kern lookups past the header, and
//! the decoding of the `x`/`H` outlines. Well-formed fonts are accepted by both.

use crate::gostd::go_err;
use schema_rs::{Error, Result};

const MAX_CMAP_SEGMENTS: u32 = 20000;
const MAX_NUM_TABLES: usize = 256;
const MAX_TABLE_LENGTH: u32 = 1 << 29;
const MAX_TABLE_OFFSET: u32 = 1 << 29;
const MAX_GLYPH_DATA_LENGTH: u32 = 64 * 1024;

fn err(m: &str) -> Error {
    go_err(format!("sfnt: {m}"))
}

const INVALID_BOUNDS: &str = "invalid bounds";
const INVALID_CMAP: &str = "invalid cmap table";

#[derive(Clone, Copy, Default)]
struct Table {
    offset: u32,
    length: u32,
}

fn u16b(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([
        b.get(i).copied().unwrap_or(0),
        b.get(i + 1).copied().unwrap_or(0),
    ])
}

fn u32b(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([
        b.get(i).copied().unwrap_or(0),
        b.get(i + 1).copied().unwrap_or(0),
        b.get(i + 2).copied().unwrap_or(0),
        b.get(i + 3).copied().unwrap_or(0),
    ])
}

struct Src<'a>(&'a [u8]);

impl<'a> Src<'a> {
    /// `source.view`.
    fn view(&self, offset: i64, length: i64) -> Result<&'a [u8]> {
        if offset < 0 || offset > offset + length || offset + length > self.0.len() as i64 {
            return Err(err(INVALID_BOUNDS));
        }
        Ok(&self.0[offset as usize..(offset + length) as usize])
    }

    /// `source.u16(buf, t, i)`.
    fn u16(&self, t: Table, i: i64) -> Result<u16> {
        if i < 0 || i64::from(t.length) < i + 2 {
            return Err(err(INVALID_BOUNDS));
        }
        Ok(u16b(self.view(i64::from(t.offset) + i, 2)?, 0))
    }

    /// `source.u32(buf, t, i)`.
    fn u32(&self, t: Table, i: i64) -> Result<u32> {
        if i < 0 || i64::from(t.length) < i + 4 {
            return Err(err(INVALID_BOUNDS));
        }
        Ok(u32b(self.view(i64::from(t.offset) + i, 4)?, 0))
    }
}

#[derive(Default)]
struct Tables {
    cblc: Table,
    cff: Table,
    os2: Table,
    cmap: Table,
    glyf: Table,
    gpos: Table,
    head: Table,
    hhea: Table,
    hmtx: Table,
    kern: Table,
    loca: Table,
    maxp: Table,
    name: Table,
    post: Table,
}

/// The cmap lookup Go builds (`glyphIndexFunc`).
enum Cmap {
    Format0(Box<[u8; 256]>),
    Format4 {
        entries: Vec<(u16, u16, u16, u16)>,
        indexes_base: u32,
        indexes_length: u32,
    },
    Format6 {
        first: u16,
        entries: Vec<u16>,
    },
    Format12(Vec<(u32, u32, u32)>),
}

struct Font<'a> {
    src: Src<'a>,
    t: Tables,
    post_script: bool,
}

fn initialize_tables(src: &[u8]) -> Result<Font<'_>> {
    let s = Src(src);
    let buf = s.view(0, 12)?;
    let post_script = match u32b(buf, 0) {
        0x0001_0000 | 0x7472_7565 => false,
        0x4f54_544f => true,
        0x0000_0100 | 0x7474_6366 => {
            return Err(err("invalid single font (data is a font collection)"));
        }
        _ => return Err(err("invalid font")),
    };
    let n = usize::from(u16b(buf, 4));
    if n > MAX_NUM_TABLES {
        return Err(err("unsupported number of tables"));
    }
    let dir = s.view(12, 16 * n as i64)?;
    let mut t = Tables::default();
    let mut final_offset: i64 = 0;
    let mut prev: Option<u32> = None;
    for rec in dir.chunks(16) {
        let tag = u32b(rec, 0);
        if prev.is_some_and(|p| tag <= p) {
            return Err(err("invalid table tag order"));
        }
        prev = Some(tag);
        let (o, len) = (u32b(rec, 8), u32b(rec, 12));
        if o > MAX_TABLE_OFFSET || len > MAX_TABLE_LENGTH {
            return Err(err("unsupported table offset or length"));
        }
        if o & 3 != 0 {
            return Err(err("invalid table offset"));
        }
        final_offset = final_offset.max(i64::from(o + len));
        let table = Table {
            offset: o,
            length: len,
        };
        match &tag.to_be_bytes() {
            b"CBLC" => t.cblc = table,
            b"CFF " => t.cff = table,
            b"OS/2" => t.os2 = table,
            b"cmap" => t.cmap = table,
            b"glyf" => t.glyf = table,
            b"GPOS" => t.gpos = table,
            b"head" => t.head = table,
            b"hhea" => t.hhea = table,
            b"hmtx" => t.hmtx = table,
            b"kern" => t.kern = table,
            b"loca" => t.loca = table,
            b"maxp" => t.maxp = table,
            b"name" => t.name = table,
            b"post" => t.post = table,
            _ => {}
        }
    }
    if final_offset > src.len() as i64 {
        return Err(err("invalid source data"));
    }
    Ok(Font {
        src: s,
        t,
        post_script,
    })
}

/// `sfnt.Parse(src)`: whether Go accepts the font.
pub(crate) fn parse(src: &[u8]) -> Result<()> {
    let f = initialize_tables(src)?;
    let t = &f.t;
    // parseHead
    if t.head.length != 54 {
        return Err(err("invalid head table"));
    }
    let units_per_em = f.src.u16(t.head, 18)?;
    if units_per_em == 0 {
        return Err(err("invalid head table"));
    }
    for i in 0..4 {
        f.src.u16(t.head, 36 + 2 * i)?;
    }
    let long_loca = f.src.u16(t.head, 50)? != 0;
    // parseMaxp
    if t.maxp.length != if f.post_script { 6 } else { 32 } {
        return Err(err("invalid maxp table"));
    }
    let num_glyphs = i64::from(f.src.u16(t.maxp, 4)?);
    // parseGlyphData
    let locations = glyph_data(&f, num_glyphs, long_loca)?;
    // parseCmap
    let cmap = parse_cmap(&f)?;
    parse_kern(&f)?;
    parse_gpos(&f)?;
    // parseHhea
    if t.hhea.length != 36 {
        return Err(err("invalid hhea table"));
    }
    let n_hmetrics = i64::from(f.src.u16(t.hhea, 34)?);
    if n_hmetrics > num_glyphs || n_hmetrics == 0 {
        return Err(err("invalid hhea table"));
    }
    for i in [4, 6, 8, 20, 18] {
        f.src.u16(t.hhea, i)?;
    }
    // parseHmtx (both lengths Go accepts, computed as uint32)
    let hl = i64::from(t.hmtx.length);
    if hl != (4 * n_hmetrics) & 0xffff_ffff
        && hl != (4 * n_hmetrics + 2 * (num_glyphs - n_hmetrics)) & 0xffff_ffff
    {
        return Err(err("invalid hmtx table"));
    }
    let has_os2_heights = parse_os2(&f)?;
    parse_post(&f, num_glyphs)?;
    if !has_os2_heights {
        // initOS2VersionBelow2: the tops of `x` and `H`.
        for r in ['x', 'H'] {
            let ind = glyph_index(&f, &cmap, r)?;
            if ind == 0 {
                continue;
            }
            view_glyph_data(&f, &locations, ind)?;
        }
    }
    Ok(())
}

/// `parseGlyphData`: the glyph locations (`numGlyphs + 1` of them).
fn glyph_data(f: &Font<'_>, num_glyphs: i64, long_loca: bool) -> Result<Vec<u32>> {
    let t = &f.t;
    let locations = if f.post_script {
        cff_check(f, num_glyphs)?;
        // The CFF CharStrings offsets; only their count matters here.
        vec![0; (num_glyphs + 1) as usize]
    } else if t.loca.length != 0 {
        let want = if long_loca { 4 } else { 2 } * (num_glyphs + 1);
        if i64::from(t.loca.length) != want {
            return Err(err("invalid loca table"));
        }
        let buf = f
            .src
            .view(i64::from(t.loca.offset), i64::from(t.loca.length))?;
        (0..=num_glyphs as usize)
            .map(|i| {
                if long_loca {
                    u32b(buf, 4 * i).wrapping_add(t.glyf.offset)
                } else {
                    (2 * u32::from(u16b(buf, 2 * i))).wrapping_add(t.glyf.offset)
                }
            })
            .collect()
    } else if t.cblc.length != 0 {
        vec![0; (num_glyphs + 1) as usize]
    } else {
        Vec::new()
    };
    if locations.len() as i64 != num_glyphs + 1 {
        return Err(err("invalid location data"));
    }
    Ok(locations)
}

/// The CFF table of an `OTTO` font, checked with ttf-parser's CFF parser.
fn cff_check(f: &Font<'_>, num_glyphs: i64) -> Result<()> {
    let data = f
        .src
        .view(i64::from(f.t.cff.offset), i64::from(f.t.cff.length))?;
    if data.len() < 4 {
        return Err(err(INVALID_BOUNDS));
    }
    if data[0] != 1 || data[1] != 0 || data[2] != 4 {
        return Err(err("unsupported CFF version"));
    }
    match ttf_parser::cff::Table::parse(data) {
        Some(cff) if i64::from(cff.number_of_glyphs()) == num_glyphs => Ok(()),
        _ => Err(err("invalid CFF table")),
    }
}

fn platform_encoding_width(pid: u16, psid: u16) -> u32 {
    match (pid, psid) {
        (0, 3) => 2,
        (0, 4) => 4,
        (1, 0) => 1,
        (3, 0) | (3, 1) => 2,
        (3, 10) => 4,
        _ => 0,
    }
}

fn parse_cmap(f: &Font<'_>) -> Result<Cmap> {
    let t = f.t.cmap;
    if t.length < 4 {
        return Err(err(INVALID_CMAP));
    }
    let n = u32::from(f.src.u16(t, 2)?);
    if u64::from(t.length) < 4 + 8 * u64::from(n) {
        return Err(err(INVALID_CMAP));
    }
    let (mut best_width, mut best) = (0, (0u32, 0u32, 0u16));
    for i in 0..n {
        let buf = f.src.view(i64::from(t.offset) + 4 + 8 * i64::from(i), 8)?;
        let (pid, psid) = (u16b(buf, 0), u16b(buf, 2));
        let width = platform_encoding_width(pid, psid);
        if width <= best_width {
            continue;
        }
        let offset = u32b(buf, 4);
        if offset > t.length.wrapping_sub(4) {
            return Err(err(INVALID_CMAP));
        }
        let b = f.src.view(i64::from(t.offset) + i64::from(offset), 4)?;
        let format = u16b(b, 0);
        let supported = match format {
            0 => pid == 1 && psid == 0,
            4 | 6 | 12 => true,
            _ => false,
        };
        if !supported {
            continue;
        }
        best_width = width;
        best = (offset, u32::from(u16b(b, 2)), format);
    }
    if best_width == 0 {
        return Err(err("unsupported cmap encodings"));
    }
    let (offset, length, format) = best;
    let base = i64::from(t.offset);
    match format {
        0 => {
            if length != 6 + 256 || offset.wrapping_add(length) > t.length {
                return Err(err(INVALID_CMAP));
            }
            let buf = f.src.view(base + i64::from(offset), i64::from(length))?;
            let mut table = [0u8; 256];
            table.copy_from_slice(&buf[6..262]);
            Ok(Cmap::Format0(Box::new(table)))
        }
        4 => {
            if offset.wrapping_add(14) > t.length {
                return Err(err(INVALID_CMAP));
            }
            let buf = f.src.view(base + i64::from(offset), 14)?;
            let mut offset = offset + 14;
            let seg_count = u16b(buf, 6);
            if seg_count & 1 != 0 {
                return Err(err(INVALID_CMAP));
            }
            let seg_count = seg_count / 2;
            if u32::from(seg_count) > MAX_CMAP_SEGMENTS {
                return Err(err("unsupported number of cmap segments"));
            }
            let e_length = 8 * u32::from(seg_count) + 2;
            if offset.wrapping_add(e_length) > t.length {
                return Err(err(INVALID_CMAP));
            }
            let buf = f.src.view(base + i64::from(offset), i64::from(e_length))?;
            offset += e_length;
            let n = usize::from(seg_count);
            let entries = (0..n)
                .map(|i| {
                    (
                        u16b(buf, 2 * i),
                        u16b(buf, 2 * n + 2 + 2 * i),
                        u16b(buf, 4 * n + 2 + 2 * i),
                        u16b(buf, 6 * n + 2 + 2 * i),
                    )
                })
                .collect();
            Ok(Cmap::Format4 {
                entries,
                indexes_base: t.offset.wrapping_add(offset),
                indexes_length: t.length.wrapping_sub(offset),
            })
        }
        6 => {
            if offset.wrapping_add(10) > t.length {
                return Err(err(INVALID_CMAP));
            }
            let buf = f.src.view(base + i64::from(offset), 10)?;
            let offset = offset + 10;
            let first = u16b(buf, 6);
            let count = u16b(buf, 8);
            let e_length = 2 * u32::from(count);
            if offset.wrapping_add(e_length) > t.length {
                return Err(err(INVALID_CMAP));
            }
            let entries = if count != 0 {
                let buf = f.src.view(base + i64::from(offset), i64::from(e_length))?;
                (0..usize::from(count)).map(|i| u16b(buf, 2 * i)).collect()
            } else {
                Vec::new()
            };
            Ok(Cmap::Format6 { first, entries })
        }
        _ => {
            if offset.wrapping_add(16) > t.length {
                return Err(err(INVALID_CMAP));
            }
            let buf = f.src.view(base + i64::from(offset), 16)?;
            let length = u32b(buf, 4);
            if t.length < offset || length > t.length - offset {
                return Err(err(INVALID_CMAP));
            }
            let offset = offset + 16;
            let groups = u32b(buf, 12);
            if groups > MAX_CMAP_SEGMENTS {
                return Err(err("unsupported number of cmap segments"));
            }
            let e_length = 12 * groups;
            if 16 + e_length != length {
                return Err(err(INVALID_CMAP));
            }
            let buf = f.src.view(base + i64::from(offset), i64::from(e_length))?;
            let entries = (0..groups as usize)
                .map(|i| {
                    (
                        u32b(buf, 12 * i),
                        u32b(buf, 12 * i + 4),
                        u32b(buf, 12 * i + 8),
                    )
                })
                .collect();
            Ok(Cmap::Format12(entries))
        }
    }
}

/// `(*Font).GlyphIndex(b, r)` (`charmap.Macintosh` for the ASCII letters asked here is the
/// identity).
fn glyph_index(f: &Font<'_>, cmap: &Cmap, r: char) -> Result<u32> {
    let c = u32::from(r);
    Ok(match cmap {
        Cmap::Format0(table) => u32::from(table[c as usize & 0xff]),
        Cmap::Format4 {
            entries,
            indexes_base,
            indexes_length,
        } => {
            let c = c as u16;
            let (mut i, mut j) = (0usize, entries.len());
            while i < j {
                let h = i + (j - i) / 2;
                let (end, start, delta, offset) = entries[h];
                if c < start {
                    j = h;
                } else if end < c {
                    i = h + 1;
                } else if offset == 0 {
                    return Ok(u32::from(c.wrapping_add(delta)));
                } else {
                    let rel = 2 * (h as i64 - entries.len() as i64 + i64::from(c - start));
                    let off = (u32::from(offset) as i64 + rel) as u32;
                    if off > *indexes_length || off.wrapping_add(2) > *indexes_length {
                        return Err(err(INVALID_CMAP));
                    }
                    let x = f.src.view(i64::from(indexes_base.wrapping_add(off)), 2)?;
                    return Ok(u32::from(u16b(x, 0)));
                }
            }
            0
        }
        Cmap::Format6 { first, entries } => {
            let c16 = c as u16;
            if c16 < *first {
                return Ok(0);
            }
            entries
                .get(usize::from(c16 - first))
                .map_or(0, |&g| u32::from(g))
        }
        Cmap::Format12(entries) => {
            let (mut i, mut j) = (0usize, entries.len());
            while i < j {
                let h = i + (j - i) / 2;
                let (start, end, delta) = entries[h];
                if c < start {
                    j = h;
                } else if end < c {
                    i = h + 1;
                } else {
                    return Ok((c - start).wrapping_add(delta) & 0xffff);
                }
            }
            0
        }
    })
}

/// `viewGlyphData`: the bounds of glyph `x`'s data.
fn view_glyph_data(f: &Font<'_>, locations: &[u32], x: u32) -> Result<()> {
    let x = x as usize;
    if locations.len().saturating_sub(1) <= x {
        // ErrNotFound from LoadGlyph is returned by glyphTopOS2.
        return Err(err("not found"));
    }
    let (i, j) = (locations[x], locations[x + 1]);
    if j < i {
        return Err(err("invalid glyph data length"));
    }
    if j - i > MAX_GLYPH_DATA_LENGTH {
        return Err(err("unsupported glyph data length"));
    }
    if !f.post_script {
        f.src.view(i64::from(i), i64::from(j - i))?;
    }
    Ok(())
}

fn parse_kern(f: &Font<'_>) -> Result<()> {
    let t = f.t.kern;
    if t.length == 0 {
        return Ok(());
    }
    if t.length < 4 {
        return Err(err("invalid kern table"));
    }
    let buf = f.src.view(i64::from(t.offset), 4)?;
    let offset = i64::from(t.offset) + 4;
    let length = i64::from(t.length) - 4;
    match u16b(buf, 0) {
        0 => {
            if u16b(buf, 2) == 0 {
                return Ok(());
            }
            if length < 6 {
                return Err(err("invalid kern table"));
            }
            let b = f.src.view(offset, 6)?;
            if u16b(b, 0) != 0 {
                return Err(err("unsupported kern table"));
            }
            let sub_len = i64::from(u16b(b, 2));
            if sub_len < 6 || length < sub_len {
                return Err(err("invalid kern table"));
            }
            if b[5] != 0x01 {
                return Err(err("unsupported kern table"));
            }
            if b[4] != 0 {
                return Err(err("unsupported kern table"));
            }
            let (offset, length, sub_len) = (offset + 6, length - 6, (sub_len - 6) as u16);
            if length < 8 {
                return Err(err("invalid kern table"));
            }
            let b = f.src.view(offset, 8)?;
            let pairs = i64::from(u16b(b, 0));
            let n = 8 + 6 * pairs;
            if length < n || sub_len != n as u16 {
                return Err(err("invalid kern table"));
            }
            Ok(())
        }
        1 => {
            if buf[2] != 0 || buf[3] != 0 {
                return Err(err("unsupported kern table"));
            }
            Ok(())
        }
        _ => Err(err("unsupported kern table")),
    }
}

/// The `GPOS` header `parseGPOSKern` checks before it walks the kern lookups.
fn parse_gpos(f: &Font<'_>) -> Result<()> {
    let t = f.t.gpos;
    if t.length == 0 {
        return Ok(());
    }
    if t.length < 10 {
        return Err(err("invalid GPOS table"));
    }
    let buf = f.src.view(i64::from(t.offset), 10)?;
    if u16b(buf, 0) != 1 || u16b(buf, 2) > 1 {
        return Err(err("unsupported GPOS table"));
    }
    Ok(())
}

/// `parseOS2`: whether the table gives the x height and cap height (version 2 or later).
fn parse_os2(f: &Font<'_>) -> Result<bool> {
    let t = f.t.os2;
    if t.length == 0 {
        return Ok(false);
    }
    if t.length < 2 {
        return Err(err("invalid OS/2 table"));
    }
    let vers = f.src.u16(t, 0)?;
    if vers < 2 {
        if t.length < 68 {
            return Err(err("invalid OS/2 table"));
        }
        return Ok(false);
    }
    if t.length < 96 {
        return Err(err("invalid OS/2 table"));
    }
    f.src.u16(t, 86)?;
    f.src.u16(t, 88)?;
    Ok(true)
}

fn parse_post(f: &Font<'_>, num_glyphs: i64) -> Result<()> {
    let t = f.t.post;
    if t.length < 32 {
        return Err(err("invalid post table"));
    }
    match f.src.u32(t, 0)? {
        0x10000 | 0x30000 => {}
        0x20000 => {
            if i64::from(t.length) < 32 + 2 + ((2 * num_glyphs) & 0xffff_ffff) {
                return Err(err("invalid post table"));
            }
        }
        _ => return Err(err("unsupported post table")),
    }
    f.src.u32(t, 4)?;
    f.src.u16(t, 8)?;
    f.src.u16(t, 10)?;
    f.src.u32(t, 12)?;
    Ok(())
}

/// `charmap.Macintosh` (golang.org/x/text) for bytes 0x80..=0xFF.
const MAC_ROMAN: [char; 128] = [
    'Ä', 'Å', 'Ç', 'É', 'Ñ', 'Ö', 'Ü', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç', 'é', 'è', 'ê', 'ë', 'í',
    'ì', 'î', 'ï', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ', 'ú', 'ù', 'û', 'ü', '†', '°', '¢', '£', '§', '•',
    '¶', 'ß', '®', '©', '™', '´', '¨', '≠', 'Æ', 'Ø', '∞', '±', '≤', '≥', '¥', 'µ', '∂', '∑', '∏',
    'π', '∫', 'ª', 'º', 'Ω', 'æ', 'ø', '¿', '¡', '¬', '√', 'ƒ', '≈', '∆', '«', '»', '…', '\u{a0}',
    'À', 'Ã', 'Õ', 'Œ', 'œ', '–', '—', '“', '”', '‘', '’', '÷', '◊', 'ÿ', 'Ÿ', '⁄', '€', '‹', '›',
    'ﬁ', 'ﬂ', '‡', '·', '‚', '„', '‰', 'Â', 'Ê', 'Á', 'Ë', 'È', 'Í', 'Î', 'Ï', 'Ì', 'Ó', 'Ô',
    '\u{f8ff}', 'Ò', 'Ú', 'Û', 'Ù', 'ı', 'ˆ', '˜', '¯', '˘', '˙', '˚', '¸', '˝', '˛', 'ˇ',
];

/// `(*sfnt.Font).Name(nil, id)` of a font [`parse`] accepted; `None` where Go returns an
/// error (ffff then skips the font).
pub(crate) fn name(src: &[u8], id: u16) -> Result<Option<String>> {
    let Ok(f) = initialize_tables(src) else {
        return Ok(None);
    };
    let t = f.t.name;
    if t.length < 6 {
        return Ok(None);
    }
    let Ok(head) = f.src.view(i64::from(t.offset), 6) else {
        return Ok(None);
    };
    let n = u16b(head, 2);
    if u64::from(t.length) < 6 + 12 * u64::from(n) {
        return Ok(None);
    }
    let string_offset = i64::from(u16b(head, 4));
    for i in 0..i64::from(n) {
        let Ok(rec) = f.src.view(i64::from(t.offset) + 6 + 12 * i, 12) else {
            return Ok(None);
        };
        if u16b(rec, 6) != id {
            continue;
        }
        let mac = match u32b(rec, 0) {
            0x0001_0000 => true,
            0x0003_0001 => false,
            _ => continue,
        };
        let len = i64::from(u16b(rec, 8));
        let off = i64::from(u16b(rec, 10));
        let Ok(b) = f.src.view(i64::from(t.offset) + off + string_offset, len) else {
            return Ok(None);
        };
        if mac {
            return Ok(Some(
                b.iter()
                    .map(|&c| {
                        if c < 0x80 {
                            char::from(c)
                        } else {
                            MAC_ROMAN[usize::from(c - 0x80)]
                        }
                    })
                    .collect(),
            ));
        }
        if b.len() % 2 != 0 {
            return Ok(None);
        }
        return Ok(Some(
            b.chunks(2)
                .map(|c| {
                    char::from_u32(u32::from(u16::from_be_bytes([c[0], c[1]])))
                        .unwrap_or('\u{FFFD}')
                })
                .collect(),
        ));
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn errors() {
        let e = |b: &[u8]| parse(b).err().map(|e| e.to_string());
        assert_eq!(e(b"short"), Some("sfnt: invalid bounds".into()));
        assert_eq!(
            e(b"wxyz\0\0\0\0\0\0\0\0"),
            Some("sfnt: invalid font".into())
        );
        assert_eq!(
            e(b"ttcf\0\0\0\0\0\0\0\0"),
            Some("sfnt: invalid single font (data is a font collection)".into())
        );
        // A directory without tables has no head.
        assert_eq!(
            e(b"OTTO\0\0\0\0\0\0\0\0"),
            Some("sfnt: invalid head table".into())
        );
    }

    #[test]
    fn mac_roman() {
        assert_eq!(MAC_ROMAN[0], 'Ä');
        assert_eq!(MAC_ROMAN[0xDB - 0x80], '€');
        assert_eq!(MAC_ROMAN[0xFF - 0x80], 'ˇ');
    }
}
