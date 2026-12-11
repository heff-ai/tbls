//! Rust port of tbls `output/gviz/gviz.go`: the ER diagram images `tbls doc` writes
//! (`schema.<fmt>`, `<table>.<fmt>`, `viewpoint-<id>.<fmt>`) and `tbls out -t svg|png|jpg`
//! prints, for `er.format` `svg`, `png` and `jpg`.
//!
//! The DOT is `output-rs`' port of `output/dot` (byte for byte Go's). It is rendered in
//! pure Rust with graphviz-pure 1.2.0 (Graphviz 16.1.0) instead of go-graphviz (Graphviz
//! 12.1.2 as WASM), as ADR-009/ADR-012 of `rust/DECISIONS.md` decided, with two fixes
//! of the image path the review asked for:
//!
//! - [`labels`]: a tail label Graphviz 16 places on a table's text is moved next to its port
//!   (the DOT is not changed);
//! - [`fonts`], [`measure`]: PNG/JPG text is drawn with bundled Arimo (Regular, and Bold for
//!   the `Arial Bold` table names) or, when `er.font` (a path or a system font keyword) is
//!   set, with that font (ADR-014), and the raster layout measures text with the same fonts.
//!
//! File names, paths, the lines printed on stdout, the order of side effects and the error
//! messages are Go's. Anything this crate cannot reproduce is [`Error::Unsupported`], which
//! [`output`] returns before any side effect (no line printed, no file created), so the
//! caller can still fall back to the Go original.

pub mod fonts;
mod fuzzy;
mod gostd;
pub mod labels;
pub mod measure;
pub mod render;
pub mod textfit;

pub use render::ImageFormat;
pub use schema_rs::{Error, Result};

use config_rs::Config;
use fonts::CustomFont;
use output_rs::{Dot, Output};
use schema_rs::{Schema, TableId, Viewpoint};
use std::cell::OnceCell;
use std::io::Write;

/// Go `gviz.Gviz`.
pub struct Gviz<'a> {
    config: &'a Config,
    dot: Dot<'a>,
    font: OnceCell<Result<Option<CustomFont>>>,
}

impl<'a> Gviz<'a> {
    /// Go `gviz.New(c)`.
    pub fn new(c: &'a Config) -> Self {
        Gviz {
            config: c,
            dot: Dot::new(c),
            font: OnceCell::new(),
        }
    }

    /// `er.font` resolved as Go's `getFaceFunc` does (once per `Gviz`; Go repeats it for
    /// every image with the same result).
    fn font(&self) -> Result<Option<CustomFont>> {
        self.font
            .get_or_init(|| {
                if self.config.er.font.is_empty() {
                    Ok(None)
                } else {
                    fonts::resolve_er_font(&self.config.er.font).map(Some)
                }
            })
            .clone()
    }

    /// Go `(*Gviz).render`: the image of a DOT document.
    fn render(&self, dot: &[u8]) -> Result<Vec<u8>> {
        let format = ImageFormat::parse(&self.config.er.format).ok_or_else(|| {
            Error::Unsupported(format!(
                "go-graphviz format {:?} is not rendered by this port",
                self.config.er.format
            ))
        })?;
        let font = self.font()?;
        let dot = std::str::from_utf8(dot)
            .map_err(|_| Error::Unsupported("DOT that is not UTF-8".into()))?;
        render::render(dot, format, font.as_ref())
    }

    fn image(&self, make: impl FnOnce(&mut Vec<u8>) -> Result<()>) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        make(&mut buf)?;
        self.render(&buf)
    }

    /// Go `OutputSchema`: the image of the whole schema.
    pub fn schema_image(&self, s: &Schema) -> Result<Vec<u8>> {
        go_bytes_not_rendered(s)?;
        self.image(|b| self.dot.output_schema(b, s))
    }

    /// Go `OutputTable`: the image of table `t` of `s`.
    pub fn table_image(&self, s: &Schema, t: TableId) -> Result<Vec<u8>> {
        go_bytes_not_rendered(s)?;
        self.image(|b| self.dot.output_table(b, s, t))
    }

    /// Go `OutputViewpoint`: the image of a viewpoint.
    pub fn viewpoint_image(&self, v: &Viewpoint) -> Result<Vec<u8>> {
        self.image(|b| self.dot.output_viewpoint(b, v))
    }

    /// Go `OutputViewpoint(wr, v)`.
    pub fn output_viewpoint(&self, wr: &mut dyn Write, v: &Viewpoint) -> Result<()> {
        write_all(wr, &self.viewpoint_image(v)?)
    }
}

/// ADR-018: a schema holding text that is not UTF-8. go-graphviz hands those bytes to
/// Graphviz C, whose HTML labels then fail (expat) and fall back to plain text, so edges to
/// the label's ports fail with `node NAME, port PORT unrecognized` after the image is written
/// (exit 1). graphviz-pure does not model that yet: the original renders these.
fn go_bytes_not_rendered(s: &Schema) -> Result<()> {
    if s.holds_go_bytes() {
        return Err(Error::Unsupported(
            "an ER image of a schema holding text that is not UTF-8".into(),
        ));
    }
    Ok(())
}

fn write_all(wr: &mut dyn Write, b: &[u8]) -> Result<()> {
    wr.write_all(b)
        .map_err(|e| Error::Unsupported(format!("writing the image: {e}")))
}

impl Output for Gviz<'_> {
    /// Go `OutputSchema(wr, s)` (`tbls out -t svg|png|jpg`). Nothing is written on error.
    fn output_schema(&self, wr: &mut dyn Write, s: &Schema) -> Result<()> {
        write_all(wr, &self.schema_image(s)?)
    }

    /// Go `OutputTable(wr, t)`. Nothing is written on error.
    fn output_table(&self, wr: &mut dyn Write, s: &Schema, t: TableId) -> Result<()> {
        write_all(wr, &self.table_image(s, t)?)
    }
}

/// One file [`output`] writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageFile {
    /// The base name (`schema.svg`, `users.png`, `viewpoint-0.svg`).
    pub name: String,
}

/// The files Go's `gviz.Output` writes, in order: schema, every table, every viewpoint.
pub fn image_files(s: &Schema, er_format: &str) -> Vec<ImageFile> {
    let mut v = vec![ImageFile {
        name: format!("schema.{er_format}"),
    }];
    for &t in &s.tables {
        v.push(ImageFile {
            name: format!("{}.{er_format}", s.table(t).name),
        });
    }
    for (i, vp) in s.viewpoints.iter().enumerate() {
        v.push(ImageFile {
            name: format!(
                "{}.{er_format}",
                schema_rs::viewpoint_name(&vp.id, i as i64)
            ),
        });
    }
    v
}

/// Go `outputErExists`.
fn output_er_exists(s: &Schema, er_format: &str, path: &str, escaped: bool) -> bool {
    image_files(s, er_format)
        .iter()
        .any(|f| gostd::lexists(&gostd::join(path, &f.name), escaped))
}

/// Go `gviz.Output(s, c, force)`: writes every ER image under `c.doc_path` and prints each
/// file's path (`filepath.Join(docPath, name)`) on `stdout` before writing it.
///
/// Every image is rendered before the first side effect, so an [`Error::Unsupported`]
/// leaves no trace. A Go error (an existing file without `force`, a directory or file that
/// cannot be made, a template execution error, an `er.font` that cannot be found or
/// parsed) happens at the point Go reports it: after the lines and (empty) files Go
/// printed and created before it.
pub fn output(s: &Schema, c: &Config, force: bool, stdout: &mut dyn Write) -> Result<()> {
    let er_format = c.er.format.as_str();
    let files = image_files(s, er_format);
    let g = Gviz::new(c);

    // Render first. `failed` is the index of the image whose generation returns a Go
    // error (Go creates its file, then fails).
    let mut images: Vec<Vec<u8>> = Vec::with_capacity(files.len());
    let mut failed: Option<(usize, Error)> = None;
    let jobs = std::iter::once(Job::Schema)
        .chain(s.tables.iter().map(|&t| Job::Table(t)))
        .chain(s.viewpoints.iter().map(Job::Viewpoint));
    for (i, job) in jobs.enumerate() {
        let r = match job {
            Job::Schema => g.schema_image(s),
            Job::Table(t) => g.table_image(s, t),
            Job::Viewpoint(v) => g.viewpoint_image(v),
        };
        match r {
            Ok(b) => images.push(b),
            Err(e @ Error::Unsupported(_)) => return Err(e),
            Err(e) => {
                failed = Some((i, e));
                break;
            }
        }
    }

    let output_path = c.doc_path.as_str();
    let full_path = gostd::abs(output_path)?;
    if !force && output_er_exists(s, er_format, &full_path, c.escaped()) {
        return Err(gostd::go_err("output ER diagram files already exists"));
    }
    gostd::mkdir_all(&full_path, c.escaped())?;
    for (i, f) in files.iter().enumerate() {
        let line = format!("{}\n", gostd::join(output_path, &f.name));
        stdout
            .write_all(line.as_bytes())
            .map_err(|e| Error::Unsupported(format!("writing stdout: {e}")))?;
        let path = gostd::join(&full_path, &f.name);
        let mut file = gostd::create(&path, c.escaped())?;
        if let Some((fi, e)) = &failed
            && *fi == i
        {
            return Err(e.clone());
        }
        let Some(b) = images.get(i) else {
            return Err(Error::Unsupported("image was not rendered".into()));
        };
        file.write_all(b)
            .map_err(|e| gostd::path_error("write", &path, &e))?;
    }
    Ok(())
}

enum Job<'s> {
    Schema,
    Table(TableId),
    Viewpoint(&'s Viewpoint),
}
