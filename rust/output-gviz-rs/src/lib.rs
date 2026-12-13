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
//! messages are Go's, including go-graphviz's error after an image (`gv12`: Graphviz 12's
//! last message, e.g. for a schema holding text that is not UTF-8). `Error::Unsupported`
//! only carries a recorded Go crash (`godiag`, D7).

pub mod fonts;
mod freetype;
mod fuzzy;
mod gostd;
pub(crate) mod gv12;
pub mod labels;
pub mod measure;
pub mod render;
mod sfnt;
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

    /// Go `(*Gviz).render`: the image of a DOT document (Go's bytes), and the error
    /// go-graphviz returns after writing it.
    fn render(&self, dot: &[u8]) -> Result<render::Image> {
        // tbls validates `er.format` (`svg`, `png`, `jpg`, `mermaid`) and only renders
        // images for the first three, so any other value never reaches this point.
        let format = ImageFormat::parse(&self.config.er.format).ok_or_else(|| {
            Error::Go(format!("unsupported ER format: {}", self.config.er.format))
        })?;
        let font = self.font()?;
        render::render_go(dot, format, font.as_ref())
    }

    /// The DOT made by `make` inside a Go-bytes scope (ADR-018: text that is not UTF-8 is
    /// written as Go's bytes), rendered.
    fn image(
        &self,
        go_bytes: bool,
        make: impl FnOnce(&mut Vec<u8>) -> Result<()>,
    ) -> Result<render::Image> {
        let mut buf = Vec::new();
        {
            let _scope = schema_rs::gostr::Scope::new(go_bytes || schema_rs::gostr::active());
            make(&mut buf)?;
        }
        self.render(&buf)
    }

    /// Go `OutputSchema`: the image of the whole schema, and the error go-graphviz returns
    /// after writing it.
    pub fn schema_image(&self, s: &Schema) -> Result<render::Image> {
        self.image(s.holds_go_bytes(), |b| self.dot.output_schema(b, s))
    }

    /// Go `OutputTable`: the image of table `t` of `s`.
    pub fn table_image(&self, s: &Schema, t: TableId) -> Result<render::Image> {
        self.image(s.holds_go_bytes(), |b| self.dot.output_table(b, s, t))
    }

    /// Go `OutputViewpoint`: the image of a viewpoint.
    pub fn viewpoint_image(&self, v: &Viewpoint) -> Result<render::Image> {
        let go_bytes = v.schema.as_deref().is_some_and(Schema::holds_go_bytes);
        self.image(go_bytes, |b| self.dot.output_viewpoint(b, v))
    }

    /// Go `OutputViewpoint(wr, v)`.
    pub fn output_viewpoint(&self, wr: &mut dyn Write, v: &Viewpoint) -> Result<()> {
        let _run = output_rs::tmpl::Run::begin();
        write_image(wr, self.viewpoint_image(v)?)
    }
}

/// Go writes the rendered image to `wr`, then returns go-graphviz's error, if any.
fn write_image(wr: &mut dyn Write, img: render::Image) -> Result<()> {
    write_all(wr, &img.bytes)?;
    match img.error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// `io.Writer.Write` of the image (go-graphviz's `w.Write([]byte(s))`); the callers write
/// to memory, so this only fails for a writer that refuses bytes.
fn write_all(wr: &mut dyn Write, b: &[u8]) -> Result<()> {
    wr.write_all(b)
        .map_err(|e| Error::Go(gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string())))
}

impl Output for Gviz<'_> {
    /// Go `OutputSchema(wr, s)` (`tbls out -t svg|png|jpg`): the image, then go-graphviz's
    /// error (a schema holding text that is not UTF-8, ...).
    fn output_schema(&self, wr: &mut dyn Write, s: &Schema) -> Result<()> {
        let _run = output_rs::tmpl::Run::begin();
        write_image(wr, self.schema_image(s)?)
    }

    /// Go `OutputTable(wr, t)`.
    fn output_table(&self, wr: &mut dyn Write, s: &Schema, t: TableId) -> Result<()> {
        let _run = output_rs::tmpl::Run::begin();
        write_image(wr, self.table_image(s, t)?)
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
/// Images are rendered up to the first one that fails, then the side effects happen in Go's
/// order: a Go error (an existing file without `force`, a directory or file that cannot be
/// made, a template execution error, an `er.font` that cannot be found or parsed,
/// go-graphviz's error after an image, e.g. for a schema holding text that is not UTF-8)
/// happens at the point Go reports it, after the lines and files Go printed and wrote before
/// it (including the image go-graphviz wrote before its error).
pub fn output(s: &Schema, c: &Config, force: bool, stdout: &mut dyn Write) -> Result<()> {
    let _run = output_rs::tmpl::Run::begin();
    let er_format = c.er.format.as_str();
    let g = Gviz::new(c);
    output_rs::tmpl::register_nil_groups(s);
    output_rs::tmpl::note_viewpoint_schemas(s);

    // Render first. `failed` is the index of the image whose generation returns a Go
    // error (Go creates its file, writes what go-graphviz rendered, then fails). A template
    // may change the schema in place (`.Schema.Sort`, ...): each image reads the schema as
    // it is then (`output_rs::tmpl::current`), as Go re-reads `s.Tables[i]`, and its file
    // is named from it.
    use output_rs::tmpl::current;
    let mut files: Vec<ImageFile> = Vec::new();
    let mut images: Vec<Vec<u8>> = Vec::new();
    let mut failed: Option<(usize, Error)> = None;
    let n_tables = s.tables.len();
    let n_viewpoints = s.viewpoints.len();
    for i in 0..1 + n_tables + n_viewpoints {
        let sc = current(s);
        let r = if i == 0 {
            files.push(ImageFile {
                name: format!("schema.{er_format}"),
            });
            g.schema_image(sc)
        } else if i <= n_tables {
            let t = sc.tables[i - 1];
            files.push(ImageFile {
                name: format!("{}.{er_format}", sc.table(t).name),
            });
            g.table_image(sc, t)
        } else {
            let k = i - 1 - n_tables;
            let v = &sc.viewpoints[k];
            files.push(ImageFile {
                name: format!("{}.{er_format}", schema_rs::viewpoint_name(&v.id, k as i64)),
            });
            g.viewpoint_image(v)
        };
        match r {
            Ok(render::Image { bytes, error }) => {
                images.push(bytes);
                if let Some(e) = error {
                    failed = Some((i, e));
                    break;
                }
            }
            Err(e) => {
                images.push(Vec::new());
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
        // fmt.Printf's error is ignored by Go.
        let _ = stdout.write_all(line.as_bytes());
        let path = gostd::join(&full_path, &f.name);
        let mut file = gostd::create(&path, c.escaped())?;
        let b = images.get(i).map_or(&[][..], Vec::as_slice);
        let written = file.write_all(b);
        // tbls' deferred `gviz.Close()` error replaces the render's own (a failed write).
        if let Some((fi, e)) = &failed
            && *fi == i
        {
            return Err(e.clone());
        }
        written.map_err(|e| gostd::path_error("write", &path, &e))?;
    }
    Ok(())
}
