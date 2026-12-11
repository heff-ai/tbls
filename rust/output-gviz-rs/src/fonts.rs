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

/// Go `getFaceFunc(keyword)`: resolve, read and parse the font. Errors (and crashes) are
/// Go's: freetype's `truetype.Parse` for a TrueType file, x/image's `sfnt.Parse` for a name
/// ending in `.otf`. Any font Go accepts is drawn ([`drawing`]).
pub fn resolve_er_font(keyword: &str) -> Result<CustomFont> {
    let path = match std::fs::metadata(os_path(keyword)) {
        Ok(md) if !md.is_dir() => keyword.to_string(),
        _ => fuzzy_find_path(keyword)?,
    };
    let clean = gostd::clean(&path);
    let data =
        std::fs::read(os_path(&clean)).map_err(|e| gostd::path_error("open", &clean, &e))?;
    if path.ends_with(".otf") {
        crate::sfnt::parse(&data)?;
    } else {
        crate::freetype::parse(&data)?;
    }
    Ok(CustomFont {
        path,
        data: Arc::new(data),
    })
}

/// The OS path of a font path: Go's bytes of a name that is not UTF-8 are carried as
/// `schema_rs::gostr` escapes (see [`walk`]).
fn os_path(p: &str) -> std::path::PathBuf {
    if !schema_rs::gostr::has_escapes(p) {
        return std::path::PathBuf::from(p);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&schema_rs::gostr::unescape(p)))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(p)
    }
}

/// The font database the raster images are drawn with.
pub fn database(custom: Option<&CustomFont>) -> Arc<fontdb::Database> {
    drawing(custom).db
}

/// Adds the faces of `data` to `db` with `aliases` before their own family names (fontdb
/// matches a family by any of its names; the first one is what usvg reports). Returns the
/// ids and face indexes added. A font fontdb does not list (no usable `name` table, which
/// Go's parsers do not need) is added under `aliases` with the weight of its `OS/2` table.
fn add_faces(
    db: &mut fontdb::Database,
    data: Arc<Vec<u8>>,
    aliases: &[&str],
    first_only: bool,
) -> Vec<(fontdb::ID, u32)> {
    let mut added = Vec::new();
    let ids = db.load_font_source(fontdb::Source::Binary(data.clone()));
    if ids.is_empty() && !aliases.is_empty() {
        let weight = os2_weight(&data).unwrap_or(400);
        let info = fontdb::FaceInfo {
            id: fontdb::ID::dummy(),
            source: fontdb::Source::Binary(data),
            index: 0,
            families: aliases
                .iter()
                .map(|a| ((*a).to_string(), fontdb::Language::English_UnitedStates))
                .collect(),
            post_script_name: CUSTOM_FAMILY.replace(' ', "-"),
            style: fontdb::Style::Normal,
            weight: fontdb::Weight(weight),
            stretch: fontdb::Stretch::Normal,
            monospaced: false,
        };
        added.push((db.push_face_info(info), 0));
        return added;
    }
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

/// `usWeightClass` of the first face's `OS/2` table.
fn os2_weight(data: &[u8]) -> Option<u16> {
    let start = if u32_at(data, 0)? == 0x7474_6366 {
        u32_at(data, 12)? as usize
    } else {
        0
    };
    let tables = usize::from(u16_at(data, start + 4)?);
    let os2 = (0..tables).find_map(|i| {
        let rec = start + 12 + 16 * i;
        (data.get(rec..rec + 4)? == b"OS/2").then(|| u32_at(data, rec + 8))?
    })? as usize;
    u16_at(data, os2 + 4).filter(|w| (1..=1000).contains(w))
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

/// `filepath.Walk(root, fn)`: names in byte order, symlinks not followed into, unreadable
/// entries skipped (the walk function returns nil on an error). A name that is not UTF-8 is
/// carried as `schema_rs::gostr` escapes (Go's bytes).
fn walk(path: &str, l: &mut Listed) -> Result<()> {
    let Ok(md) = std::fs::symlink_metadata(os_path(path)) else {
        return Ok(());
    };
    if md.is_dir() {
        let Ok(rd) = std::fs::read_dir(os_path(path)) else {
            return Ok(());
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .map(|e| os_name(&e.file_name()))
            .collect();
        names.sort_by_cached_key(|n| schema_rs::gostr::unescape(n).into_owned());
        for n in names {
            walk(&gostd::join(path, &n), l)?;
        }
        return Ok(());
    }
    visit_file(path, l)
}

/// A directory entry's name as Go's bytes (escaped where they are not UTF-8).
fn os_name(name: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        schema_rs::gostr::from_go_bytes(name.as_bytes()).into_owned()
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().into_owned()
    }
}

/// The walk function of `listFonts` for a file.
fn visit_file(path: &str, l: &mut Listed) -> Result<()> {
    let lp = path.to_lowercase();
    let truetype = lp.ends_with(".ttf") || lp.ends_with(".ttc");
    if !truetype && !lp.ends_with(".otf") {
        return Ok(());
    }
    let abs = gostd::abs(path)?;
    // os.ReadFile(filepath.Clean(path)): its error ends the walk and FuzzyFindPath.
    let clean = gostd::clean(path);
    let d = std::fs::read(os_path(&clean)).map_err(|e| read_file_error(&clean, &e))?;
    let name = if truetype {
        match crate::freetype::parse(&d) {
            Ok(()) => crate::freetype::name(&d, 4)?,
            Err(e @ Error::Unsupported(_)) => return Err(e),
            Err(_) => return Ok(()),
        }
    } else {
        match crate::sfnt::parse(&d) {
            Ok(()) => {}
            Err(e @ Error::Unsupported(_)) => return Err(e),
            Err(_) => return Ok(()),
        }
        match crate::sfnt::name(&d, 4) {
            Ok(Some(n)) => n,
            Ok(None) => return Ok(()),
            Err(e) => return Err(e),
        }
    };
    l.names.push(name.clone());
    l.fonts.push((name, abs.clone()));
    let base = gosys::filepath::NATIVE.base(&abs);
    // norm.NFKC.String(filepath.Base(abs)).
    let base: String = unicode_normalization::UnicodeNormalization::nfkc(base.as_str()).collect();
    l.paths.push(base.clone());
    l.fonts.push((base, abs));
    Ok(())
}

/// `os.ReadFile`'s error: `open` when the file cannot be opened, `read` when reading fails
/// (a directory reached through a symbolic link).
fn read_file_error(path: &str, e: &std::io::Error) -> Error {
    let op = if e.kind() == std::io::ErrorKind::IsADirectory {
        "read"
    } else {
        "open"
    };
    gostd::path_error(op, path, e)
}

// ------------------------------------------------------------------ byte helpers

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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_font_without_a_name_table_is_drawn() {
        // Go's freetype needs no `name` table; fontdb lists no face without one.
        let mut data = ARIMO_REGULAR.to_vec();
        let n = usize::from(u16_at(&data, 4).unwrap());
        for i in 0..n {
            let rec = 12 + 16 * i;
            if &data[rec..rec + 4] == b"name" {
                data[rec..rec + 4].copy_from_slice(b"nam~");
            }
        }
        assert!(crate::freetype::parse(&data).is_ok());
        let mut probe = fontdb::Database::new();
        probe.load_font_data(data.clone());
        assert!(probe.is_empty(), "fontdb lists it");
        let font = CustomFont {
            path: "x.ttf".into(),
            data: Arc::new(data),
        };
        let d = drawing(Some(&font));
        let q = fontdb::Query {
            families: &[fontdb::Family::Name(CUSTOM_FAMILY)],
            ..Default::default()
        };
        let id = d.db.query(&q).expect("the font is in the drawing database");
        assert_eq!(d.db.face(id).map(|f| f.weight.0), Some(400));
    }

    #[test]
    fn bundled_faces_parse_and_resolve() {
        assert!(crate::freetype::parse(ARIMO_REGULAR).is_ok());
        assert!(crate::freetype::parse(ARIMO_BOLD).is_ok());
        assert_eq!(
            crate::freetype::name(ARIMO_BOLD, 4).ok().as_deref(),
            Some("Arimo Bold")
        );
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
}

/// Development probe (`examples/fontprobe.rs`): what Go's parser says of a font file, as
/// `OK <hex of name 4>`, `ERR <message>` or `PANIC <runtime error>`, like the Go probe in
/// `tests/fixtures/generator/fontprobe_main.go.txt`.
#[doc(hidden)]
pub fn probe(data: &[u8], otf: bool) -> String {
    let r = if otf {
        crate::sfnt::parse(data).and_then(|()| {
            crate::sfnt::name(data, 4).map(|n| match n {
                Some(n) => hex(&n),
                None => "name-err".to_string(),
            })
        })
    } else {
        crate::freetype::parse(data)
            .and_then(|()| crate::freetype::name(data, 4).map(|n| hex(&n)))
    };
    match r {
        Ok(n) if n == "name-err" => "OK name-err".to_string(),
        Ok(n) => format!("OK {n}"),
        Err(Error::Go(m)) => format!("ERR {m}"),
        Err(Error::Unsupported(r)) => match godiag::crash::take() {
            Some(c) => format!(
                "PANIC {}",
                c.first_line().trim_start_matches("panic: ")
            ),
            None => format!("UNSUPPORTED {r}"),
        },
    }
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}
