//! Fonts of the PNG/JPG images: the bundled faces and `er.font` (ADR-014).
//!
//! The raster layout measures every text with the faces it is drawn with
//! ([`crate::measure`]), so text fits its cells whatever the font. SVG output keeps
//! Graphviz's built-in metric tables and is not affected by anything here.
//!
//! - Without `er.font`: bundled Arimo Regular and Bold (SIL OFL 1.1, `fonts/OFL.txt`,
//!   Arial's metrics). `Arial`, `Helvetica`, `Times` and the generic families resolve to
//!   Arimo, regular or bold by weight; `Arial Bold` (the face tbls' templates give table
//!   names) to Arimo Bold, which is how Pango reads that name: family Arial, weight bold.
//! - With `er.font` (Go `getFaceFunc`: a font file path, or a keyword matched against the
//!   system fonts, `ffff.FuzzyFindPath`, resolved with Go's rules and error messages):
//!   every family the DOT names (`Arial`, `Arial Bold`, the PostScript and generic names)
//!   resolves to that font, as go-graphviz's font loader drew all text with it. The
//!   bundled faces only draw characters the font lacks. Bold text (`Arial Bold`,
//!   `font-weight` bold) uses the font's own weight when it is bold, its `wght` axis when
//!   it is a variable font, else a synthetic bold ([`Bold::Synthetic`]).

use crate::fuzzy;
use crate::gostd::{self, go_err};
use resvg::usvg::{self, fontdb};
use schema_rs::{Error, Result};
use std::sync::Arc;

/// Arimo Regular (wght 400 instance of Arimo[wght].ttf 1.341, subset), SIL OFL 1.1.
const ARIMO_REGULAR: &[u8] = include_bytes!("../fonts/Arimo-Regular.ttf");
/// Arimo Bold (wght 700 instance of Arimo[wght].ttf 1.341, subset), SIL OFL 1.1.
const ARIMO_BOLD: &[u8] = include_bytes!("../fonts/Arimo-Bold.ttf");

/// Family names the bundled faces are drawn for without `er.font`, and `er.font` with it
/// (with [`BOLD_FAMILY`]).
const ALIASES: &[&str] = &[
    "Arial",
    "Helvetica",
    "Times",
    "Times-Roman",
    "Times New Roman",
];
/// Family name of the bold face (tbls' `<font face="Arial Bold">`).
pub const BOLD_FAMILY: &str = "Arial Bold";
/// The family the custom font is registered under.
pub const CUSTOM_FAMILY: &str = "tbls er.font";
/// The family of the bundled faces (their own name).
const BUNDLED_FAMILY: &str = "Arimo";

/// How bold text is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bold {
    /// A bold face of the family: bundled Arimo Bold, or an `er.font` that is bold itself.
    Face,
    /// `er.font` is a variable font with a `wght` axis: bold text gets `font-weight="bold"`
    /// and resvg draws the font's weight-700 instance.
    Variable,
    /// `er.font` has one static, non-bold face: bold text is emboldened as FreeType (and so
    /// cairo/Pango) does, the outline thickened by 1/24 em (a stroke of that width in the
    /// text's colour) and every advance but the last widened by it (`letter-spacing`).
    Synthetic,
}

/// The fonts a raster image is drawn and measured with.
#[derive(Debug, Clone)]
pub struct Drawing {
    pub db: Arc<fontdb::Database>,
    pub bold: Bold,
    /// The family of text without a `font-family`.
    pub default_family: &'static str,
}

/// The font `er.font` named, read from disk.
#[derive(Debug, Clone)]
pub struct CustomFont {
    /// Path as Go resolved it (the keyword, or the matched system font's absolute path).
    pub path: String,
    pub data: Arc<Vec<u8>>,
}

/// Go `getFaceFunc(keyword)`: resolve, read and parse the font. Errors are Go's.
pub fn resolve_er_font(keyword: &str) -> Result<CustomFont> {
    let path = match std::fs::metadata(keyword) {
        Ok(md) if !md.is_dir() => keyword.to_string(),
        _ => fuzzy_find_path(keyword)?,
    };
    let clean = gostd::clean(&path);
    let data = std::fs::read(&clean).map_err(|e| gostd::path_error("open", &clean, &e))?;
    if path.ends_with(".otf") {
        // golang.org/x/image/font/sfnt.Parse: this port only checks that the face loads.
        if !loads(&data) {
            return Err(Error::Unsupported(format!(
                "er.font {path}: sfnt.Parse error messages are not reproduced"
            )));
        }
    } else {
        truetype_parse(&data)?;
        if !loads(&data) {
            return Err(Error::Unsupported(format!(
                "er.font {path}: accepted by freetype's parser but not by fontdb"
            )));
        }
    }
    Ok(CustomFont {
        path,
        data: Arc::new(data),
    })
}

fn loads(data: &[u8]) -> bool {
    let mut db = fontdb::Database::new();
    db.load_font_data(data.to_vec());
    !db.is_empty()
}

/// The font database the raster images are drawn with.
pub fn database(custom: Option<&CustomFont>) -> Arc<fontdb::Database> {
    drawing(custom).db
}

/// Adds the faces of `data` to `db` with `aliases` before their own family names (fontdb
/// matches a family by any of its names; the first one is what usvg reports). Returns the
/// ids and face indexes added.
fn add_faces(
    db: &mut fontdb::Database,
    data: Arc<Vec<u8>>,
    aliases: &[&str],
    first_only: bool,
) -> Vec<(fontdb::ID, u32)> {
    let mut added = Vec::new();
    let ids = db.load_font_source(fontdb::Source::Binary(data));
    for (n, id) in ids.into_iter().enumerate() {
        let Some(mut info) = db.face(id).cloned() else {
            continue;
        };
        db.remove_face(id);
        if first_only && n > 0 {
            // freetype's truetype.Parse reads the first font of a collection only.
            continue;
        }
        let lang = info
            .families
            .first()
            .map_or(fontdb::Language::English_UnitedStates, |f| f.1);
        let mut families: Vec<(String, fontdb::Language)> =
            aliases.iter().map(|a| ((*a).to_string(), lang)).collect();
        families.append(&mut info.families);
        info.families = families;
        let index = info.index;
        added.push((db.push_face_info(info), index));
    }
    added
}

/// The fonts of a raster image: the bundled faces, and `er.font` for every family when it
/// is set (the bundled faces then only draw what it lacks: usvg's fallback takes the
/// first face, in this order, that has the character).
pub fn drawing(custom: Option<&CustomFont>) -> Drawing {
    let mut db = fontdb::Database::new();
    let (bold, default_family) = match custom {
        None => {
            let mut bold_aliases = ALIASES.to_vec();
            bold_aliases.insert(0, BOLD_FAMILY);
            add_faces(&mut db, Arc::new(ARIMO_REGULAR.to_vec()), ALIASES, false);
            add_faces(&mut db, Arc::new(ARIMO_BOLD.to_vec()), &bold_aliases, false);
            (Bold::Face, BUNDLED_FAMILY)
        }
        Some(c) => {
            let mut aliases = vec![CUSTOM_FAMILY, BOLD_FAMILY];
            aliases.extend_from_slice(ALIASES);
            let faces = add_faces(&mut db, c.data.clone(), &aliases, true);
            add_faces(&mut db, Arc::new(ARIMO_REGULAR.to_vec()), &[], false);
            add_faces(&mut db, Arc::new(ARIMO_BOLD.to_vec()), &[], false);
            let bold = match faces.first() {
                Some((id, _)) if db.face(*id).is_some_and(|f| f.weight.0 >= 600) => Bold::Face,
                Some((_, index)) if has_wght_axis(&c.data, *index) => Bold::Variable,
                _ => Bold::Synthetic,
            };
            (bold, CUSTOM_FAMILY)
        }
    };
    for set in [
        fontdb::Database::set_serif_family,
        fontdb::Database::set_sans_serif_family,
        fontdb::Database::set_monospace_family,
        fontdb::Database::set_cursive_family,
        fontdb::Database::set_fantasy_family,
    ] {
        set(&mut db, default_family.to_string());
    }
    Drawing {
        db: Arc::new(db),
        bold,
        default_family,
    }
}

/// Whether the face `index` of `data` is a variable font whose `wght` axis reaches bold
/// (600 or more): its `fvar` table (OpenType 1.9 `fvar`, axis records of `axisSize` bytes:
/// tag, minValue, defaultValue, maxValue as 16.16 fixed).
fn has_wght_axis(data: &[u8], index: u32) -> bool {
    let wght = || -> Option<bool> {
        let start = if u32_at(data, 0)? == 0x7474_6366 {
            u32_at(data, 12 + 4 * usize::try_from(index).ok()?)? as usize
        } else {
            0
        };
        let tables = usize::from(u16_at(data, start + 4)?);
        let fvar = (0..tables).find_map(|i| {
            let rec = start + 12 + 16 * i;
            (data.get(rec..rec + 4)? == b"fvar").then(|| u32_at(data, rec + 8))?
        })? as usize;
        let axes = fvar + usize::from(u16_at(data, fvar + 4)?);
        let count = usize::from(u16_at(data, fvar + 8)?);
        let size = usize::from(u16_at(data, fvar + 10)?);
        Some((0..count).any(|i| {
            let a = axes + i * size;
            data.get(a..a + 4) == Some(b"wght".as_slice())
                && u32_at(data, a + 12).is_some_and(|max| (max >> 16) >= 600)
        }))
    };
    wght().unwrap_or(false)
}

/// Whether a `<text>` with these `font-family` and `font-weight` values is bold.
fn is_bold(family: Option<&str>, weight: Option<&str>) -> bool {
    let first = family.and_then(|f| f.split(',').next()).map(str::trim);
    first.is_some_and(|f| f.eq_ignore_ascii_case(BOLD_FAMILY))
        || match weight.map(str::trim) {
            Some("bold" | "bolder") => true,
            Some(w) => w.parse::<u16>().is_ok_and(|w| w >= 600),
            None => false,
        }
}

/// The value of attribute `name` in the start tag `tag`.
pub(crate) fn tag_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let k = format!(" {name}=\"");
    let i = tag.find(&k)? + k.len();
    let j = tag[i..].find('"')? + i;
    Some(&tag[i..j])
}

/// The SVG Graphviz wrote with the attributes [`Bold::Variable`] and [`Bold::Synthetic`]
/// add to its bold `<text>` elements. The layout measures text through the same function
/// ([`crate::measure`]), so what is drawn is what was measured.
pub fn style_text(svg: &str, bold: Bold) -> std::borrow::Cow<'_, str> {
    if bold == Bold::Face || !svg.contains("<text") {
        return std::borrow::Cow::Borrowed(svg);
    }
    let mut out = String::with_capacity(svg.len() + 256);
    let mut last = 0;
    let mut from = 0;
    while let Some(i) = svg[from..].find("<text").map(|i| i + from) {
        let Some(close) = svg[i..].find('>').map(|j| j + i) else {
            break;
        };
        from = close;
        let tag = &svg[i..close];
        let weight = tag_attr(tag, "font-weight");
        if !is_bold(tag_attr(tag, "font-family"), weight) {
            continue;
        }
        let at = i + "<text".len();
        out.push_str(&svg[last..at]);
        last = at;
        match bold {
            Bold::Variable if weight.is_none() => out.push_str(" font-weight=\"bold\""),
            Bold::Synthetic => {
                let size = tag_attr(tag, "font-size")
                    .and_then(|s| s.trim().parse::<f64>().ok())
                    .filter(|s| s.is_finite() && *s > 0.0)
                    .unwrap_or(14.0);
                let colour = tag_attr(tag, "fill").unwrap_or("#000000");
                let w = size / 24.0;
                out.push_str(&format!(
                    " stroke=\"{colour}\" stroke-width=\"{w:.4}\" stroke-linejoin=\"round\" letter-spacing=\"{w:.4}\""
                ));
            }
            _ => {}
        }
    }
    out.push_str(&svg[last..]);
    std::borrow::Cow::Owned(out)
}

/// usvg's options for drawing (and measuring) with `fonts`: no `<image>` is resolved,
/// neither a file nor a `data:` URL.
pub fn usvg_options(fonts: &Drawing) -> usvg::Options<'static> {
    usvg::Options {
        fontdb: fonts.db.clone(),
        font_family: fonts.default_family.to_string(),
        image_href_resolver: usvg::ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        ..usvg::Options::default()
    }
}

// ------------------------------------------------------------------ ffff.FuzzyFindPath

/// `github.com/k1LoW/ffff` v0.3.0 `FuzzyFindPath(keyword)`.
fn fuzzy_find_path(keyword: &str) -> Result<String> {
    let lk = keyword.to_lowercase();
    let path_only = lk.ends_with(".ttf") || lk.ends_with(".ttc") || lk.ends_with(".otf");
    let listed = list_fonts()?;
    let mut list: Vec<String> = Vec::new();
    if !path_only {
        list.extend(listed.names.iter().cloned());
    }
    list.extend(listed.paths.iter().cloned());
    let matches = fuzzy::find(keyword, &list);
    let not_found = || go_err(format!("could not find font: {keyword}"));
    let first = matches.first().ok_or_else(not_found)?;
    let key = list.get(first.index).ok_or_else(not_found)?;
    listed
        .fonts
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, p)| p.clone())
        .ok_or_else(not_found)
}

#[derive(Default)]
struct Listed {
    names: Vec<String>,
    paths: Vec<String>,
    /// Go's `fonts` map as insertion-ordered pairs; a later entry replaces an earlier one.
    fonts: Vec<(String, String)>,
}

/// `listFonts`: walk `fontdir.Get()` in `filepath.Walk` order.
fn list_fonts() -> Result<Listed> {
    let mut l = Listed::default();
    for dir in font_dirs() {
        walk(&dir, &mut l)?;
    }
    Ok(l)
}

/// `github.com/k1LoW/fontdir` v0.1.1 `Get()`.
fn font_dirs() -> Vec<String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    if cfg!(target_os = "macos") {
        return vec![
            gostd::join(&gostd::join(&home, "Library"), "Fonts"),
            "/Library/Fonts/".to_string(),
            "/System/Library/Fonts/".to_string(),
        ];
    }
    if cfg!(windows) {
        return vec![
            gostd::join(&env("windir"), "Fonts"),
            gostd::join(
                &gostd::join(&gostd::join(&env("localappdata"), "Microsoft"), "Windows"),
                "Fonts",
            ),
        ];
    }
    let mut dirs = Vec::new();
    let data_home = env("XDG_DATA_HOME");
    if data_home.is_empty() {
        dirs.push(gostd::join(&home, ".fonts"));
        dirs.push(gostd::join(
            &gostd::join(&gostd::join(&home, ".local"), "share"),
            "fonts",
        ));
    } else {
        dirs.push(gostd::join(&home, ".fonts"));
        dirs.push(gostd::join(&data_home.replace('~', &home), "fonts"));
    }
    let data_dirs = env("XDG_DATA_DIRS");
    if data_dirs.is_empty() {
        dirs.push("/usr/local/share/fonts/".to_string());
        dirs.push("/usr/share/fonts/".to_string());
    } else {
        for d in data_dirs.split(':') {
            dirs.push(gostd::join(&d.replace('~', &home), "fonts"));
        }
    }
    dirs
}

/// `filepath.Walk(root, fn)`: lexical order, symlinks not followed into, unreadable
/// entries skipped (the walk function returns nil on an error).
fn walk(path: &str, l: &mut Listed) -> Result<()> {
    let Ok(md) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    if md.is_dir() {
        let Ok(rd) = std::fs::read_dir(path) else {
            return Ok(());
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        for n in names {
            walk(&gostd::join(path, &n), l)?;
        }
        return Ok(());
    }
    visit_file(path, l)
}

fn visit_file(path: &str, l: &mut Listed) -> Result<()> {
    let lp = path.to_lowercase();
    let abs = gostd::abs(path)?;
    let name = if lp.ends_with(".ttf") || lp.ends_with(".ttc") {
        let Ok(d) = std::fs::read(path) else {
            return Err(Error::Unsupported(format!("listFonts: cannot read {path}")));
        };
        if truetype_parse(&d).is_err() {
            return Ok(());
        }
        truetype_name(&d, 4)
    } else if lp.ends_with(".otf") {
        let Ok(d) = std::fs::read(path) else {
            return Err(Error::Unsupported(format!("listFonts: cannot read {path}")));
        };
        match sfnt_name(&d, 4) {
            Some(n) => n,
            None => return Ok(()),
        }
    } else {
        return Ok(());
    };
    l.names.push(name.clone());
    l.fonts.push((name, abs.clone()));
    let base = abs.rsplit('/').next().unwrap_or(&abs).to_string();
    // Go applies Unicode NFKC to the base name; ASCII and precomposed names are unchanged.
    l.paths.push(base.clone());
    l.fonts.push((base, abs));
    Ok(())
}

// ------------------------------------------------------------------ beta/freetype/truetype

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(i)?,
        *b.get(i + 1)?,
        *b.get(i + 2)?,
        *b.get(i + 3)?,
    ]))
}

fn format_error(m: &str) -> Error {
    go_err(format!("freetype: invalid TrueType format: {m}"))
}

fn unsupported_feature(m: &str) -> Error {
    go_err(format!("freetype: unsupported TrueType feature: {m}"))
}

/// Where Go would index out of range and panic.
fn go_panic() -> Error {
    Error::Unsupported("freetype: Go panics on this font (index out of range)".into())
}

#[derive(Default)]
struct Tables<'a> {
    cmap: &'a [u8],
    head: &'a [u8],
    hhea: &'a [u8],
    hmtx: &'a [u8],
    kern: &'a [u8],
    maxp: &'a [u8],
    name: &'a [u8],
}

/// `truetype.Parse` (github.com/beta/freetype): the checks that decide whether Go accepts
/// the font, with its error messages.
fn truetype_parse(ttf: &[u8]) -> Result<()> {
    let t = truetype_tables(ttf, 0)?;
    // parseHead
    if t.head.len() != 54 {
        return Err(format_error(&format!("bad head length: {}", t.head.len())));
    }
    let loca = u16_at(t.head, 50).ok_or_else(go_panic)?;
    if loca > 1 {
        return Err(format_error(&format!("bad indexToLocFormat: {loca}")));
    }
    // parseMaxp
    if t.maxp.len() != 32 {
        return Err(format_error(&format!("bad maxp length: {}", t.maxp.len())));
    }
    let n_glyph = i64::from(u16_at(t.maxp, 4).ok_or_else(go_panic)?);
    parse_cmap(t.cmap)?;
    // parseKern
    if !t.kern.is_empty() {
        if t.kern.len() < 18 {
            return Err(format_error("kern data too short"));
        }
        let version = u16_at(t.kern, 0).ok_or_else(go_panic)?;
        if version != 0 {
            return Err(unsupported_feature(&format!("kern version: {version}")));
        }
        if u16_at(t.kern, 2).ok_or_else(go_panic)? == 0 {
            return Err(unsupported_feature("kern nTables: 0"));
        }
        let length = i64::from(u16_at(t.kern, 6).ok_or_else(go_panic)?);
        let coverage = u16_at(t.kern, 8).ok_or_else(go_panic)?;
        if coverage != 0x0001 {
            return Err(unsupported_feature(&format!(
                "kern coverage: 0x{coverage:04x}"
            )));
        }
        let n_kern = i64::from(u16_at(t.kern, 10).ok_or_else(go_panic)?);
        if 6 * n_kern != length - 14 {
            return Err(format_error("bad kern table length"));
        }
    }
    // parseHhea
    if t.hhea.len() != 36 {
        return Err(format_error(&format!("bad hhea length: {}", t.hhea.len())));
    }
    let n_hmetric = i64::from(u16_at(t.hhea, 34).ok_or_else(go_panic)?);
    if 4 * n_hmetric + 2 * (n_glyph - n_hmetric) != t.hmtx.len() as i64 {
        return Err(format_error(&format!("bad hmtx length: {}", t.hmtx.len())));
    }
    Ok(())
}

fn truetype_tables(ttf: &[u8], offset: usize) -> Result<Tables<'_>> {
    if ttf.len() < offset + 12 {
        return Err(format_error("TTF data is too short"));
    }
    let magic = u32_at(ttf, offset).ok_or_else(go_panic)?;
    let mut off = offset + 4;
    match magic {
        0x0001_0000 => {}
        0x7474_6366 => {
            if offset != 0 {
                return Err(format_error("recursive TTC"));
            }
            let v = u32_at(ttf, off).ok_or_else(go_panic)?;
            off += 4;
            if v != 0x0001_0000 && v != 0x0002_0000 {
                return Err(format_error("bad TTC version"));
            }
            let num = i64::from(u32_at(ttf, off).ok_or_else(go_panic)?);
            off += 4;
            if num <= 0 {
                return Err(format_error("bad number of TTC fonts"));
            }
            if (ttf.len() as i64 - off as i64) / 4 < num {
                return Err(format_error("TTC offset table is too short"));
            }
            let first = i64::from(u32_at(ttf, off).ok_or_else(go_panic)?);
            if first <= 0 || first > ttf.len() as i64 {
                return Err(format_error("bad TTC offset"));
            }
            return truetype_tables(ttf, first as usize);
        }
        _ => return Err(format_error("bad TTF version")),
    }
    let n = usize::from(u16_at(ttf, off).ok_or_else(go_panic)?);
    off += 8;
    if ttf.len() < 16 * n + off {
        return Err(format_error("TTF data is too short"));
    }
    let mut t = Tables::default();
    for i in 0..n {
        let x = 16 * i + off;
        let tag = ttf.get(x..x + 4).ok_or_else(go_panic)?;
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

fn read_table(ttf: &[u8], x: usize) -> Result<&[u8]> {
    let offset = u32_at(ttf, x + 8).ok_or_else(go_panic)?;
    let length = u32_at(ttf, x + 12).ok_or_else(go_panic)?;
    // Go converts to int (64-bit): never negative.
    let end = u64::from(offset) + u64::from(length);
    if end > ttf.len() as u64 {
        return Err(format_error(&format!(
            "offset + length too large: {}",
            offset.wrapping_add(length)
        )));
    }
    ttf.get(offset as usize..end as usize).ok_or_else(go_panic)
}

/// `parseSubtables`: the best Unicode, else Microsoft, record among those `pred` accepts.
fn parse_subtables(
    table: &[u8],
    name: &str,
    mut offset: usize,
    size: usize,
    pred: impl Fn(&[u8]) -> bool,
) -> Result<(usize, u32)> {
    if table.len() < 4 {
        return Err(format_error(&format!("{name} too short")));
    }
    let n = usize::from(u16_at(table, 2).ok_or_else(go_panic)?);
    if table.len() < size * n + offset {
        return Err(format_error(&format!("{name} too short")));
    }
    let mut best = None;
    for _ in 0..n {
        if pred(table.get(offset..).ok_or_else(go_panic)?) {
            let pid_psid = u32_at(table, offset).ok_or_else(go_panic)?;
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

fn parse_cmap(cmap: &[u8]) -> Result<()> {
    let (sub, _) = parse_subtables(cmap, "cmap", 4, 8, |_| true)?;
    let offset = i64::from(u32_at(cmap, sub + 4).ok_or_else(go_panic)?);
    if offset <= 0 || offset > cmap.len() as i64 {
        return Err(format_error("bad cmap offset"));
    }
    let offset = offset as usize;
    match u16_at(cmap, offset).ok_or_else(go_panic)? {
        4 => {
            let language = u16_at(cmap, offset + 4).ok_or_else(go_panic)?;
            if language != 0 {
                return Err(unsupported_feature(&format!("language: {language}")));
            }
            let seg_count_x2 = usize::from(u16_at(cmap, offset + 6).ok_or_else(go_panic)?);
            if seg_count_x2 % 2 == 1 {
                return Err(format_error(&format!("bad segCountX2: {seg_count_x2}")));
            }
            // Go reads 4 arrays of segCount u16 after a 14-byte header and a 2-byte pad.
            if offset + 16 + 4 * seg_count_x2 > cmap.len() {
                return Err(go_panic());
            }
            Ok(())
        }
        12 => {
            if u16_at(cmap, offset + 2).ok_or_else(go_panic)? != 0 {
                let b = cmap.get(offset..offset + 4).ok_or_else(go_panic)?;
                return Err(format_error(&format!(
                    "cmap format: {:02x} {:02x} {:02x} {:02x}",
                    b[0], b[1], b[2], b[3]
                )));
            }
            let length = u32_at(cmap, offset + 4).ok_or_else(go_panic)?;
            let language = u32_at(cmap, offset + 8).ok_or_else(go_panic)?;
            if language != 0 {
                return Err(unsupported_feature(&format!("language: {language}")));
            }
            let groups = u32_at(cmap, offset + 12).ok_or_else(go_panic)?;
            if length != groups.wrapping_mul(12).wrapping_add(16) {
                return Err(format_error("inconsistent cmap length"));
            }
            if offset as u64 + 16 + 12 * u64::from(groups) > cmap.len() as u64 {
                return Err(go_panic());
            }
            Ok(())
        }
        f => Err(unsupported_feature(&format!("cmap format: {f}"))),
    }
}

/// `(*truetype.Font).Name(id)`: "" when the name table has no usable record.
fn truetype_name(ttf: &[u8], id: u16) -> String {
    let Ok(t) = truetype_tables(ttf, 0) else {
        return String::new();
    };
    let name = t.name;
    let Ok((x, pid)) = parse_subtables(name, "name", 6, 12, |b| u16_at(b, 6) == Some(id)) else {
        return String::new();
    };
    let (Some(base), Some(rel), Some(len)) =
        (u16_at(name, 4), u16_at(name, x + 10), u16_at(name, x + 8))
    else {
        return String::new();
    };
    let start = usize::from(base.wrapping_add(rel));
    let Some(src) = name.get(start..start + usize::from(len)) else {
        return String::new();
    };
    if pid == 1 {
        return src.iter().map(|&c| char::from(c)).collect();
    }
    if src.len() % 2 != 0 {
        return String::new();
    }
    src.chunks(2)
        .map(|c| {
            let u = u16::from_be_bytes([c[0], c[1]]);
            char::from_u32(u32::from(u)).unwrap_or('\u{FFFD}')
        })
        .collect()
}

/// `(*sfnt.Font).Name(nil, id)` for the cases this port reads: a Windows Unicode or
/// Unicode-platform record (UTF-16BE), else a Macintosh Roman one; `None` when the font
/// does not load or has no such record.
fn sfnt_name(data: &[u8], id: u16) -> Option<String> {
    if !loads(data) {
        return None;
    }
    let off = if u32_at(data, 0)? == 0x7474_6366 {
        return None; // sfnt.Parse rejects collections
    } else {
        0
    };
    let n = usize::from(u16_at(data, off + 4)?);
    let mut name: &[u8] = &[];
    for i in 0..n {
        let x = off + 12 + 16 * i;
        if data.get(x..x + 4)? == b"name" {
            let o = u32_at(data, x + 8)? as usize;
            let l = u32_at(data, x + 12)? as usize;
            name = data.get(o..o + l)?;
        }
    }
    let count = usize::from(u16_at(name, 2)?);
    let base = usize::from(u16_at(name, 4)?);
    let mut mac: Option<String> = None;
    for i in 0..count {
        let r = 6 + 12 * i;
        let (pid, eid, nid) = (u16_at(name, r)?, u16_at(name, r + 2)?, u16_at(name, r + 6)?);
        if nid != id {
            continue;
        }
        let len = usize::from(u16_at(name, r + 8)?);
        let start = base + usize::from(u16_at(name, r + 10)?);
        let src = name.get(start..start + len)?;
        if pid == 0 || (pid == 3 && (eid == 1 || eid == 10)) {
            let units: Vec<u16> = src
                .chunks(2)
                .filter(|c| c.len() == 2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            return Some(String::from_utf16_lossy(&units));
        }
        if pid == 1 && eid == 0 && mac.is_none() {
            mac = Some(src.iter().map(|&c| char::from(c)).collect());
        }
    }
    mac
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn bundled_faces_parse_and_resolve() {
        assert!(truetype_parse(ARIMO_REGULAR).is_ok());
        assert!(truetype_parse(ARIMO_BOLD).is_ok());
        assert_eq!(truetype_name(ARIMO_BOLD, 4), "Arimo Bold");
        let db = database(None);
        for (fam, weight) in [("Arial", 400), (BOLD_FAMILY, 700), ("Helvetica", 400)] {
            let q = fontdb::Query {
                families: &[fontdb::Family::Name(fam)],
                ..Default::default()
            };
            let id = db.query(&q);
            assert_eq!(
                id.and_then(|id| db.face(id)).map(|f| f.weight.0),
                Some(weight),
                "{fam}"
            );
        }
    }

    #[test]
    fn freetype_errors() {
        assert_eq!(
            truetype_parse(b"short").err().map(|e| e.to_string()),
            Some("freetype: invalid TrueType format: TTF data is too short".into())
        );
        assert_eq!(
            truetype_parse(b"OTTO\0\0\0\0\0\0\0\0\0\0")
                .err()
                .map(|e| e.to_string()),
            Some("freetype: invalid TrueType format: bad TTF version".into())
        );
    }
}
