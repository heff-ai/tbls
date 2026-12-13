//! DOT to SVG, PNG or JPG with graphviz-pure 1.2.0 (Graphviz 16.1.0 in pure Rust).
//!
//! The pipeline is `graphviz_pure::render_dot(dot, "dot", format)`'s (parse, `dot` layout,
//! render) with one step added after the layout: [`labels::keep_labels_off_tables`]. For
//! PNG and JPG the layout measures text with the fonts the image is drawn with
//! ([`crate::measure`]; the SVG keeps Graphviz's built-in metrics), is written as the SVG
//! Graphviz's cairo job would draw (`GraphJobs::render_raster_svg_as`, what the
//! graphviz-pure CLI does for `-Tpng`), and is rasterized with resvg and those fonts
//! ([`crate::fonts`]).

use crate::fonts::{self, CustomFont, Drawing};
use crate::labels;
use crate::measure::Measurer;
use graphviz_pure_core::charset::{self, Decoded};
use graphviz_pure_core::font::with_text_measurer;
use graphviz_pure_core::{GraphvizError, diag};
use graphviz_pure_layout::{LayoutEngine, LayoutOptions};
use graphviz_pure_render::OutputFormat;
use graphviz_pure_render::decoded;
use resvg::{tiny_skia, usvg};
use schema_rs::{Error, Result};
use std::rc::Rc;

/// An image format tbls writes (`er.format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Svg,
    Png,
    Jpg,
}

impl ImageFormat {
    /// The formats `go-graphviz` was given by tbls (`svg`, `png`, `jpg`).
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "svg" => Some(Self::Svg),
            "png" => Some(Self::Png),
            "jpg" => Some(Self::Jpg),
            _ => None,
        }
    }
}

/// What a render step reports when graphviz-pure fails: go-graphviz returns Graphviz's last
/// message (`aglasterr`, e.g. a DOT syntax error of a user template); graphviz-pure's own
/// text when it wrote none.
fn gv_error(e: GraphvizError) -> Error {
    // Graphviz's messages end with a newline (`syntax error in line 1 near '}'\n`).
    let mut m = e.to_string();
    if !m.ends_with('\n') {
        m.push('\n');
    }
    Error::Go(m)
}

/// [`gv_error`] with the messages Graphviz wrote before it failed.
fn gv_error_from(e: GraphvizError, log: &[diag::RawMessage]) -> Error {
    if log.is_empty() {
        return gv_error(e);
    }
    go_text(&crate::gv12::last_message(log))
}

/// An error text of Go's bytes (escaped where they are not UTF-8, `schema_rs::gostr`).
fn go_text(b: &[u8]) -> Error {
    Error::Go(schema_rs::gostr::from_go_bytes(b).into_owned())
}

/// What tbls' `render` gives for one DOT: the image go-graphviz writes, and the error
/// go-graphviz returns after writing it (`aglasterr()` when Graphviz counted an error, see
/// [`crate::gv12`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Image {
    pub bytes: Vec<u8>,
    pub error: Option<Error>,
}

/// The laid-out graph with the label fix applied, and the number of labels it moved. Text
/// is measured with Graphviz's tables, or with the measurer the caller installed (the
/// raster path: [`raster_svg`]).
fn layout(
    dot: &Decoded,
    fix_labels: bool,
) -> std::result::Result<(graphviz_pure_core::Graph, usize), GraphvizError> {
    let (r, log) = layout_logged(dot, fix_labels);
    LAYOUT_LOG.with(|l| *l.borrow_mut() = log);
    r
}

thread_local! {
    /// The messages of the last [`layout`] on this thread (parse and layout only).
    static LAYOUT_LOG: std::cell::RefCell<Vec<diag::RawMessage>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The messages of the last [`layout`]: what Graphviz writes before tbls closes it. The
/// label fix and graphviz-pure's renderer (which lays HTML labels out again and would repeat
/// their messages) come after and are not included.
fn take_layout_log() -> Vec<diag::RawMessage> {
    LAYOUT_LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
}

#[allow(clippy::type_complexity)]
fn layout_logged(
    dot: &Decoded,
    fix_labels: bool,
) -> (
    std::result::Result<(graphviz_pure_core::Graph, usize), GraphvizError>,
    Vec<diag::RawMessage>,
) {
    graphviz_pure_render::reset_render_state();
    let (r, log) = diag::capture_raw(
        || -> std::result::Result<graphviz_pure_core::Graph, GraphvizError> {
            let mut g = decoded::parse_dot(dot)?;
            let engine = match g.graph_attrs.get("layout") {
                Some(name) if !name.trim().is_empty() => LayoutEngine::parse(name.trim())?,
                _ => LayoutEngine::Dot,
            };
            decoded::layout_graph_in_run(&mut g, engine, &mut LayoutOptions::default())?;
            Ok(g)
        },
    );
    let r = r.map(|mut g| {
        let moved = if fix_labels {
            labels::keep_labels_off_tables(&mut g)
        } else {
            0
        };
        (g, moved)
    });
    (r, log)
}

fn text(s: String) -> String {
    match charset::to_text(&s) {
        std::borrow::Cow::Borrowed(_) => s,
        std::borrow::Cow::Owned(t) => t,
    }
}

/// The SVG tbls writes for `dot`.
pub fn render_svg(dot: &str) -> Result<String> {
    render_svg_with(dot, true)
}

/// [`render_svg`], with the label fix switched off when `fix_labels` is false (then the
/// SVG is `graphviz_pure::render_dot(dot, "dot", "svg")`'s).
pub fn render_svg_with(dot: &str, fix_labels: bool) -> Result<String> {
    let (r, _) = svg_decoded(&Decoded::from_text(dot), fix_labels);
    r.map(text)
}

/// The SVG of a decoded DOT (graphviz-pure's decoded form: raw bytes as U+10FF00 + byte), and
/// every message Graphviz wrote for it.
fn svg_decoded(dot: &Decoded, fix_labels: bool) -> (Result<String>, Vec<diag::RawMessage>) {
    let (r, _diagnostics) = diag::capture(|| -> std::result::Result<String, GraphvizError> {
        let (g, _) = layout(dot, fix_labels)?;
        decoded::render_graph_named(&g, OutputFormat::Svg, "svg")
    });
    let log = take_layout_log();
    let r = r.map_err(|e| gv_error_from(e, &log));
    (r, log)
}

/// The number of head/tail labels the label fix moves in `dot` (for reports and tests).
pub fn moved_labels(dot: &str) -> Result<usize> {
    let (r, _) = diag::capture(|| layout(&Decoded::from_text(dot), true).map(|(_, n)| n));
    r.map_err(gv_error)
}

/// [`labels::LabelStats`] of `dot`'s layout, with or without the label fix.
pub fn label_stats(dot: &str, fix_labels: bool) -> Result<labels::LabelStats> {
    let (r, _) = diag::capture(|| {
        layout(&Decoded::from_text(dot), fix_labels).map(|(g, _)| labels::stats(&g))
    });
    r.map_err(gv_error)
}

/// [`label_stats`] of the PNG/JPG layout of `dot` drawn with `font` (or the bundled faces).
pub fn raster_label_stats(
    dot: &str,
    font: Option<&CustomFont>,
    fix_labels: bool,
) -> Result<labels::LabelStats> {
    let measurer = Rc::new(Measurer::new(&fonts::drawing(font)));
    let (r, _) = diag::capture(|| {
        with_text_measurer(measurer, || {
            layout(&Decoded::from_text(dot), fix_labels).map(|(g, _)| labels::stats(&g))
        })
    });
    r.map_err(gv_error)
}

/// The SVG a raster image is drawn from (Graphviz's cairo-job SVG of the measured layout,
/// restyled by [`fonts::style_text`]), its page size in points (the drawing's bounding
/// box plus `pad`, unrounded), and whether the graph set a `dpi`.
#[derive(Debug, Clone)]
pub struct RasterSvg {
    pub svg: String,
    pub page: (f64, f64),
    pub explicit_dpi: bool,
}

/// The [`RasterSvg`] of `dot` drawn with `font` (`er.font`) or the bundled faces.
pub fn render_raster_svg(
    dot: &str,
    format: ImageFormat,
    font: Option<&CustomFont>,
    fix_labels: bool,
) -> Result<RasterSvg> {
    raster_svg(
        &Decoded::from_text(dot),
        format,
        &fonts::drawing(font),
        fix_labels,
    )
    .0
    .map(|(r, _)| r)
}

/// [`render_raster_svg`] with the fonts given, and the laid-out graph.
#[allow(clippy::type_complexity)]
pub(crate) fn raster_svg(
    dot: &Decoded,
    format: ImageFormat,
    fonts: &Drawing,
    fix_labels: bool,
) -> (
    Result<(RasterSvg, graphviz_pure_core::Graph)>,
    Vec<diag::RawMessage>,
) {
    let name = match format {
        ImageFormat::Jpg => "jpg",
        _ => "png",
    };
    // Layout, label fix and rendering (which lays the HTML labels out again) all measure
    // text with the fonts the image is drawn with.
    let measurer = Rc::new(Measurer::new(fonts));
    let (r, _diagnostics) = diag::capture(|| {
        with_text_measurer(
            measurer,
            || -> std::result::Result<(RasterSvg, graphviz_pure_core::Graph), GraphvizError> {
                let (g, _) = layout(dot, fix_labels)?;
                let explicit_dpi = graphviz_pure_core::cnum::drawing_dpi(&g.graph_attrs) > 0.0;
                let pad = g
                    .graph_attrs
                    .get("pad")
                    .and_then(|p| p.split(',').next())
                    .and_then(|p| p.trim().parse::<f64>().ok())
                    .filter(|p| p.is_finite() && *p >= 0.0)
                    .map_or(4.0, |p| p * 72.0);
                let page = (
                    g.bb.ur.x - g.bb.ll.x + 2.0 * pad,
                    g.bb.ur.y - g.bb.ll.y + 2.0 * pad,
                );
                let svg = {
                    let mut jobs = graphviz_pure_render::GraphJobs::new(&g);
                    jobs.render_raster_svg_as(0, name).map(text)?
                };
                let svg = fonts::style_text(&svg, fonts.bold).into_owned();
                Ok((
                    RasterSvg {
                        svg,
                        page,
                        explicit_dpi,
                    },
                    g,
                ))
            },
        )
    });
    let log = take_layout_log();
    let r = r.map_err(|e| gv_error_from(e, &log));
    (r, log)
}

/// cairo's largest image surface (`gvrender_pango.c`).
const CAIRO_MAX: f64 = 32767.0;

/// The PNG or JPG tbls writes for `dot`.
pub fn render_raster(dot: &str, format: ImageFormat, font: Option<&CustomFont>) -> Result<Vec<u8>> {
    render_raster_with(dot, format, font, true)
}

/// [`render_raster`], with the label fix switched off when `fix_labels` is false.
pub fn render_raster_with(
    dot: &str,
    format: ImageFormat,
    font: Option<&CustomFont>,
    fix_labels: bool,
) -> Result<Vec<u8>> {
    raster_decoded(&Decoded::from_text(dot), format, font, fix_labels).0
}

/// The PNG or JPG of a decoded DOT, and every message Graphviz wrote for it.
fn raster_decoded(
    dot: &Decoded,
    format: ImageFormat,
    font: Option<&CustomFont>,
    fix_labels: bool,
) -> (Result<Vec<u8>>, Vec<diag::RawMessage>) {
    let fonts = fonts::drawing(font);
    let (r, log) = raster_svg(dot, format, &fonts, fix_labels);
    let r = r.and_then(|(raster, _)| rasterize(&raster, format, &fonts));
    (r, log)
}

/// Draws a [`RasterSvg`] as Graphviz's cairo job sizes it.
fn rasterize(raster: &RasterSvg, format: ImageFormat, fonts: &Drawing) -> Result<Vec<u8>> {
    let RasterSvg {
        svg,
        page,
        explicit_dpi,
    } = raster;
    let opt = fonts::usvg_options(fonts);
    // Graphviz writes a label's characters as they are, also those XML does not allow (a
    // schema's U+FFFE, control characters); go-graphviz draws without an XML parser. usvg
    // needs well-formed XML: such characters are drawn as U+FFFD. Reading graphviz-pure's own
    // output back cannot fail otherwise (an internal error, not a Go message, if it did).
    let svg = xml_chars(svg);
    let trees = svg_trees(&svg, &opt, USVG_NODES)?;
    // Graphviz's raster size: the page in points at 96 dpi, rounded (`ROUND` in
    // `init_job_pagination`), computed from the unrounded page (the SVG's width and height
    // are rounded to whole points). With an explicit dpi the SVG is already at that scale.
    let (mut w, mut h, mut scale) = if *explicit_dpi {
        // No tree: a page Graphviz rounded to 0 points (nothing to draw).
        let size = trees.first().map_or((0.0, 0.0), |t| {
            (t.size().width() * 0.75, t.size().height() * 0.75)
        });
        (f64::from(size.0).round(), f64::from(size.1).round(), 0.75)
    } else {
        (
            (page.0 * 96.0 / 72.0).round(),
            (page.1 * 96.0 / 72.0).round(),
            1.0,
        )
    };
    if format == ImageFormat::Png && (w >= CAIRO_MAX || h >= CAIRO_MAX) {
        let fit = (CAIRO_MAX / w).min(CAIRO_MAX / h);
        w = (w * fit).trunc();
        h = (h * fit).trunc();
        scale *= fit;
    }
    if w < 1.0 || h < 1.0 {
        // cairo writes no PNG for an empty surface (go-graphviz then writes an empty file);
        // go-graphviz encodes the empty image with image/jpeg (Go 1.27, quality 75): its
        // tables and frame header, no scan data.
        return Ok(match format {
            ImageFormat::Jpg => empty_jpeg(w.max(0.0) as u16, h.max(0.0) as u16),
            _ => Vec::new(),
        });
    }
    let (w, h) = (w as u32, h as u32);
    if format == ImageFormat::Jpg && (w > u32::from(u16::MAX) || h > u32::from(u16::MAX)) {
        // image/jpeg's limit (Go's encoder writes 16-bit dimensions too).
        return Err(Error::Go("jpeg: image is too large to encode".into()));
    }
    let transform = tiny_skia::Transform::from_scale(scale as f32, scale as f32);
    if let Some(mut pixmap) = tiny_skia::Pixmap::new(w, h) {
        for tree in &trees {
            resvg::render(tree, transform, &mut pixmap.as_mut());
        }
        return match format {
            ImageFormat::Jpg => encode_jpeg(&pixmap),
            _ => encode_png(&pixmap),
        };
    }
    // Larger than one tiny-skia pixmap (2 GiB): drawn in horizontal strips, each the same
    // drawing translated, so the image is still written in full as Go writes it.
    let strip = (((1u64 << 30) / (u64::from(w) * 4)).max(1)).min(u64::from(h)) as u32;
    let mut rows = Strips {
        trees: &trees,
        transform,
        w,
        h,
        strip,
        y: 0,
    };
    match format {
        ImageFormat::Jpg => {
            let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
            while let Some(p) = rows.next_strip()? {
                rgb.extend(jpeg_rgb(&p));
            }
            jpeg(&rgb, w, h)
        }
        _ => {
            let mut data = Vec::new();
            {
                let mut enc = png::Encoder::new(&mut data, w, h);
                enc.set_color(png::ColorType::Rgba);
                enc.set_depth(png::BitDepth::Eight);
                let mut writer = enc.write_header().map_err(png_error)?;
                let mut stream = writer.stream_writer().map_err(png_error)?;
                use std::io::Write as _;
                while let Some(p) = rows.next_strip()? {
                    stream
                        .write_all(&png_rgba(&p))
                        .map_err(|e| Error::Go(format!("png: {e}")))?;
                }
                stream.finish().map_err(png_error)?;
            }
            Ok(data)
        }
    }
}

/// usvg refuses a document of more than 1,000,000 nodes (`NodesLimitReached`); cairo, which
/// go-graphviz draws with, has no such limit. Each part [`svg_trees`] makes stays well below.
const USVG_NODES: usize = 500_000;

/// The drawing of `svg` as usvg trees drawn one after the other onto the same pixmap. One
/// tree, unless usvg refuses the document for its node count (an ER diagram of a very large
/// schema): then the document is cut between sibling elements into parts of at most `limit`
/// XML nodes, each part keeping the open and close tags of its ancestors (the `<svg>` root,
/// Graphviz's graph group with its transform, a node's `<g>`/`<a>`), so every part has the
/// same size and coordinates and the parts drawn in document order paint what the whole
/// document paints (Graphviz's groups carry no opacity, filter or mask, so drawing a group's
/// children in two passes is drawing them in one). A `<defs>` stays with the element after it.
fn svg_trees(svg: &str, opt: &usvg::Options, limit: usize) -> Result<Vec<usvg::Tree>> {
    let failed = |e: &dyn std::fmt::Display| Error::Go(format!("rasterizing the ER diagram: {e}"));
    match usvg::Tree::from_str(svg, opt) {
        // `limit` below usvg's own is for the tests: they cut documents usvg accepts.
        Ok(t) if limit >= USVG_NODES => return Ok(vec![t]),
        // `width="0pt"` (an empty graph with `pad=0`): Graphviz's page is empty.
        Err(usvg::Error::InvalidSize) => return Ok(Vec::new()),
        Ok(_) | Err(usvg::Error::ParsingFailed(usvg::roxmltree::Error::NodesLimitReached)) => {}
        Err(e) => return Err(failed(&e)),
    }
    let xml = usvg::roxmltree::Document::parse_with_options(
        svg,
        usvg::roxmltree::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )
    .map_err(|e| failed(&e))?;
    let mut parts = Vec::new();
    let root = xml.root_element();
    split_parts(
        svg,
        root,
        svg[..root.range().start].to_string(),
        svg[root.range().end..].to_string(),
        limit,
        &mut parts,
    );
    parts
        .iter()
        .map(|p| usvg::Tree::from_str(p, opt).map_err(|e| failed(&e)))
        .collect()
}

/// Appends to `out` the parts of `el`'s subtree (wrapped in `open`..`close`), each of at most
/// `limit` nodes where an element's own subtree allows it.
fn split_parts(
    svg: &str,
    el: usvg::roxmltree::Node,
    open: String,
    close: String,
    limit: usize,
    out: &mut Vec<String>,
) {
    let count = |n: usvg::roxmltree::Node| n.descendants().count();
    let kids: Vec<_> = el.children().collect();
    let (Some(first), Some(last)) = (kids.first(), kids.last()) else {
        out.push(format!("{open}{}{close}", &svg[el.range()]));
        return;
    };
    let open = format!("{open}{}", &svg[el.range().start..first.range().start]);
    let close = format!("{}{close}", &svg[last.range().end..el.range().end]);
    // Units: a child, or a `<defs>` with the sibling after it.
    let mut units: Vec<(usize, usize, usize)> = Vec::new(); // (first kid, last kid, nodes)
    let mut i = 0;
    while i < kids.len() {
        let mut j = i;
        let mut n = count(kids[i]);
        while kids[j].tag_name().name() == "defs" && j + 1 < kids.len() {
            j += 1;
            n += count(kids[j]);
        }
        units.push((i, j, n));
        i = j + 1;
    }
    let text = |a: usize, b: usize| &svg[kids[a].range().start..kids[b].range().end];
    let mut run: Option<(usize, usize, usize)> = None;
    let flush = |run: &mut Option<(usize, usize, usize)>, out: &mut Vec<String>| {
        if let Some((a, b, _)) = run.take() {
            out.push(format!("{open}{}{close}", text(a, b)));
        }
    };
    for (a, b, n) in units {
        if n > limit && a == b && kids[a].is_element() && kids[a].has_children() {
            flush(&mut run, out);
            split_parts(svg, kids[a], open.clone(), close.clone(), limit, out);
            continue;
        }
        match run {
            Some((ra, _, rn)) if rn + n <= limit => run = Some((ra, b, rn + n)),
            _ => {
                flush(&mut run, out);
                run = Some((a, b, n));
            }
        }
    }
    flush(&mut run, out);
}

/// What Go's `jpeg.Encode(w, img, nil)` writes for a `w`x`h` image without pixels (`w` or
/// `h` 0): the frame of a 0x0 image Go wrote (`go_empty.jpg`, a `tbls doc` probe with an
/// empty `pad=0` graph) with the dimensions set; no MCU is written for an empty image.
fn empty_jpeg(w: u16, h: u16) -> Vec<u8> {
    let mut b = include_bytes!("go_empty.jpg").to_vec();
    // SOF0 at 136: marker, length, precision, height, width (big-endian).
    b[141..143].copy_from_slice(&h.to_be_bytes());
    b[143..145].copy_from_slice(&w.to_be_bytes());
    b
}

/// `s` with every character XML 1.0 does not allow replaced by U+FFFD.
fn xml_chars(s: &str) -> std::borrow::Cow<'_, str> {
    let bad = |c: char| {
        matches!(c, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}')
            || c == '\u{FFFE}'
            || c == '\u{FFFF}'
    };
    if !s.chars().any(bad) {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(
        s.chars()
            .map(|c| if bad(c) { '\u{FFFD}' } else { c })
            .collect(),
    )
}

/// Horizontal strips of a drawing too large for one pixmap.
struct Strips<'t> {
    trees: &'t [usvg::Tree],
    transform: tiny_skia::Transform,
    w: u32,
    h: u32,
    strip: u32,
    y: u32,
}

impl Strips<'_> {
    fn next_strip(&mut self) -> Result<Option<tiny_skia::Pixmap>> {
        if self.y >= self.h {
            return Ok(None);
        }
        let rows = self.strip.min(self.h - self.y);
        let mut p = tiny_skia::Pixmap::new(self.w, rows)
            .ok_or_else(|| Error::Go("runtime: out of memory".into()))?;
        let t = self.transform.post_translate(0.0, -(self.y as f32));
        for tree in self.trees {
            resvg::render(tree, t, &mut p.as_mut());
        }
        self.y += rows;
        Ok(Some(p))
    }
}

/// An encoder error: the PNG encoder writes to memory and only fails on parameters this
/// module never gives it.
fn png_error(e: png::EncodingError) -> Error {
    Error::Go(format!("png: {e}"))
}

fn png_rgba(pixmap: &tiny_skia::Pixmap) -> Vec<u8> {
    pixmap
        .pixels()
        .iter()
        .flat_map(|p| {
            let c = p.demultiply();
            [c.red(), c.green(), c.blue(), c.alpha()]
        })
        .collect()
}

fn encode_png(pixmap: &tiny_skia::Pixmap) -> Result<Vec<u8>> {
    let pixels = png_rgba(pixmap);
    let mut data = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut data, pixmap.width(), pixmap.height());
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(png_error)?;
        writer.write_image_data(&pixels).map_err(png_error)?;
    }
    Ok(data)
}

/// JPEG has no alpha: composite onto white, Graphviz's background.
fn jpeg_rgb(pixmap: &tiny_skia::Pixmap) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(pixmap.width() as usize * pixmap.height() as usize * 3);
    for p in pixmap.pixels() {
        let c = p.demultiply();
        let a = u32::from(c.alpha());
        let over = |v: u8| ((u32::from(v) * a + 255 * (255 - a) + 127) / 255) as u8;
        rgb.extend([over(c.red()), over(c.green()), over(c.blue())]);
    }
    rgb
}

fn jpeg(rgb: &[u8], w: u32, h: u32) -> Result<Vec<u8>> {
    let (Ok(w16), Ok(h16)) = (u16::try_from(w), u16::try_from(h)) else {
        return Err(Error::Go("jpeg: image is too large to encode".into()));
    };
    let mut out = Vec::new();
    jpeg_encoder::Encoder::new(&mut out, 90)
        .encode(rgb, w16, h16, jpeg_encoder::ColorType::Rgb)
        .map_err(|e| Error::Go(format!("jpeg: {e}")))?;
    Ok(out)
}

fn encode_jpeg(pixmap: &tiny_skia::Pixmap) -> Result<Vec<u8>> {
    jpeg(&jpeg_rgb(pixmap), pixmap.width(), pixmap.height())
}

/// Render `dot` in `format` (text DOT; the error go-graphviz would return after the image
/// is an error here).
pub fn render(dot: &str, format: ImageFormat, font: Option<&CustomFont>) -> Result<Vec<u8>> {
    let img = render_go(dot.as_bytes(), format, font)?;
    match img.error {
        Some(e) => Err(e),
        None => Ok(img.bytes),
    }
}

/// tbls' `render` of a DOT given as Go's bytes: the image go-graphviz writes and the error
/// it returns afterwards ([`Image`]); an `Err` when go-graphviz writes nothing (a DOT that
/// does not parse, a layout that fails).
pub fn render_go(dot: &[u8], format: ImageFormat, font: Option<&CustomFont>) -> Result<Image> {
    // cgraph's lexer state carried from the previous parse of this process (see
    // [`LEXER_CARRY`]): the rest of the line after the last graph's closing brace is read
    // first, so a syntax error reports Go's line number (`doc`: `line 2` for a table image's
    // first line after the schema image).
    let carry = LEXER_CARRY.with(|c| std::mem::take(&mut *c.borrow_mut()));
    let joined;
    let dot = if carry.is_empty() {
        dot
    } else {
        joined = [carry.as_slice(), dot].concat();
        joined.as_slice()
    };
    let r = render_go_once(dot, format, font);
    let parsed = match &r {
        Ok(_) => true,
        // cgraph's parse errors (`syntax error in line N near ...`, `... scanning a quoted
        // string`, `... HTML string`) flush the lexer (`aglexbad`); a later failure (layout)
        // came after a successful parse.
        Err(Error::Go(m)) => !m.starts_with("syntax error in line"),
        Err(Error::Unsupported(_)) => false,
    };
    if parsed {
        let rest = after_graph_line(dot).to_vec();
        LEXER_CARRY.with(|c| *c.borrow_mut() = rest);
    }
    r
}

thread_local! {
    /// What go-graphviz's cgraph lexer still holds after the last successful `agmemread` of
    /// the process: the parser stops at the graph's closing brace (`endgraph` -> `aglexeof`
    /// pushes back its end token) and `memiofread` feeds flex one line at a time, so the rest
    /// of that line stays in flex's buffer and is lexed first by the next parse (only a
    /// failed parse flushes it, `aglexbad`). For tbls' templates that is the `"\n"` after
    /// `}`: every later syntax error is one line further down than in a fresh process
    /// (checked against go-graphviz 0.2.10 with sequences of good and bad DOT documents).
    /// Thread-local: the front door renders on one thread, and parallel tests stay apart.
    static LEXER_CARRY: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The bytes after the first graph's closing brace up to and including the end of that line
/// (cgraph's `memiofread` line), empty when the DOT has no complete graph. Strings, HTML
/// strings and comments are skipped as cgraph's lexer does.
fn after_graph_line(dot: &[u8]) -> &[u8] {
    let mut i = 0;
    let mut depth = 0usize;
    let mut line_start = true;
    while let Some(&c) = dot.get(i) {
        match c {
            b'"' => {
                i += 1;
                while let Some(&d) = dot.get(i) {
                    match d {
                        b'\\' => i += 2,
                        b'"' => break,
                        _ => i += 1,
                    }
                }
                i += 1;
                line_start = false;
                continue;
            }
            b'<' => {
                let mut nest = 0usize;
                while let Some(&d) = dot.get(i) {
                    match d {
                        b'<' => nest += 1,
                        b'>' => {
                            nest -= 1;
                            if nest == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                i += 1;
                line_start = false;
                continue;
            }
            b'/' if dot.get(i + 1) == Some(&b'*') => {
                i = match dot
                    .get(i + 2..)
                    .and_then(|r| r.windows(2).position(|w| w == b"*/"))
                {
                    Some(k) => i + 2 + k + 2,
                    None => dot.len(),
                };
                continue;
            }
            b'/' if dot.get(i + 1) == Some(&b'/') => {
                while dot.get(i).is_some_and(|&d| d != b'\n') {
                    i += 1;
                }
                continue;
            }
            b'#' if line_start => {
                while dot.get(i).is_some_and(|&d| d != b'\n') {
                    i += 1;
                }
                continue;
            }
            b'{' => depth += 1,
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    let rest = dot.get(i + 1..).unwrap_or_default();
                    let end = rest
                        .iter()
                        .position(|&d| d == b'\n')
                        .map_or(rest.len(), |k| k + 1);
                    return rest.get(..end).unwrap_or_default();
                }
            }
            _ => {}
        }
        line_start = c == b'\n';
        i += 1;
    }
    &[]
}

/// [`render_go`] of one DOT input as cgraph reads it (with the carried lexer state).
fn render_go_once(dot: &[u8], format: ImageFormat, font: Option<&CustomFont>) -> Result<Image> {
    let decoded = Decoded::decode_slice(dot);
    let (bridged, sentinels) = crate::gv12::bridge_html_labels(decoded.as_str());
    let dot = Decoded::from_decoded(bridged);
    match format {
        ImageFormat::Svg => {
            let (r, log) = svg_decoded(&dot, true);
            let bytes = r.map(|s| charset::encode(&s).into_owned())?;
            let error = crate::gv12::last_error(log, &sentinels).map(|b| go_text(&b));
            Ok(Image { bytes, error })
        }
        _ => {
            let (r, log) = raster_decoded(&dot, format, font, true);
            let bytes = r?;
            // Graphviz's messages come from its own text metrics (go-graphviz measures
            // with them for every format): an error is reported as the SVG layout reports
            // it.
            let error = if crate::gv12::last_error(log, &sentinels).is_some() {
                let (_, log) = svg_decoded(&dot, true);
                crate::gv12::last_error(log, &sentinels).map(|b| go_text(&b))
            } else {
                None
            };
            Ok(Image { bytes, error })
        }
    }
}

use crate::gv12::TEXT_ELEMENTS;

/// The first text element with no content (`<font ...></font>`, `<b/>`; control characters
/// in between are dropped by `htmllex.c`'s `characters`), as tbls' templates write for an
/// empty table name. Graphviz 16 / graphviz-pure accept it; go-graphviz's Graphviz 12 fails
/// the label with `syntax error in line ...`, which [`render_go`] reproduces
/// ([`crate::gv12`]). Scans the whole DOT (a report helper; the render scans each label).
pub fn empty_html_text_element(dot: &str) -> Option<&'static str> {
    let b = dot.as_bytes();
    let mut i = 0;
    while let Some(off) = b[i..].iter().position(|&c| c == b'<') {
        let start = i + off + 1;
        i = start;
        let name_len = b[start..]
            .iter()
            .take_while(|c| c.is_ascii_alphabetic())
            .count();
        let name = &b[start..start + name_len];
        let Some(tag) = TEXT_ELEMENTS
            .iter()
            .find(|t| t.as_bytes().eq_ignore_ascii_case(name))
        else {
            continue;
        };
        let mut j = start + name_len;
        if !matches!(b.get(j), Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')) {
            continue;
        }
        // The rest of the start tag; quoted attribute values may hold `>`.
        let mut quote = None;
        while let Some(&c) = b.get(j) {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == b'"' || c == b'\'' => quote = Some(c),
                None if c == b'>' => break,
                None => {}
            }
            j += 1;
        }
        if j >= b.len() {
            return None;
        }
        if b[j - 1] == b'/' {
            return Some(tag);
        }
        let mut k = j + 1;
        while b.get(k).is_some_and(|&c| c < b' ') {
            k += 1;
        }
        let close = &b[k..];
        if close.starts_with(b"</") && close.len() >= 2 + name_len {
            let n = &close[2..2 + name_len];
            let rest = &close[2 + name_len..];
            let after = rest
                .iter()
                .position(|c| !c.is_ascii_whitespace())
                .map(|p| rest[p]);
            if n.eq_ignore_ascii_case(name) && after == Some(b'>') {
                return Some(tag);
            }
        }
    }
    None
}

#[cfg(test)]
mod empty_element_tests {
    use super::empty_html_text_element as f;

    #[test]
    fn graphviz_12_syntax_errors() {
        // Each of these made go-graphviz v0.2.10 fail (Go probe, 2026-12-10).
        assert_eq!(f(r#"<td><font color="x"></font></td>"#), Some("font"));
        assert_eq!(f("<td>a<b></b></td>"), Some("b"));
        assert_eq!(f("<td><FONT></FONT>x</td>"), Some("font"));
        assert_eq!(f("<td>x<i></i></td>"), Some("i"));
        assert_eq!(f("<td>x<sub></sub></td>"), Some("sub"));
        assert_eq!(f("<td>x<font>y<b></b></font></td>"), Some("b"));
        assert_eq!(
            f(r#"<font face="Arial Bold" point-size="18"></font>&nbsp;"#),
            Some("font")
        );
        assert_eq!(f("<b>\n</b>"), Some("b"));
        assert_eq!(f(r#"<font a=">"></font>"#), Some("font"));
    }

    #[test]
    fn accepted() {
        assert_eq!(f("<td><font> </font></td>"), None);
        assert_eq!(f("<td>x</td>"), None);
        assert_eq!(
            f(r#"<font face="Arial Bold" point-size="18">b</font>"#),
            None
        );
        assert_eq!(f("<table><tr><td><br/></td></tr></table>"), None);
        assert_eq!(f("<bold></bold> <fontx></fontx>"), None);
        assert_eq!(f("<font><br/></font>"), None);
        assert_eq!(f("<b"), None);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod part_tests {
    use super::*;

    fn draw(trees: &[usvg::Tree], w: u32, h: u32) -> Vec<u8> {
        let mut p = tiny_skia::Pixmap::new(w, h).unwrap();
        for t in trees {
            resvg::render(t, tiny_skia::Transform::identity(), &mut p.as_mut());
        }
        p.data().to_vec()
    }

    #[test]
    fn parts_draw_what_the_whole_draws() {
        // An ER-like graph: HTML tables, edges, a cluster; cut into parts of at most 12 XML
        // nodes, which also cuts inside the nodes' groups.
        let dot = r##"digraph g { node [shape=plaintext];
            subgraph cluster_a { label="c"; a [label=<<table><tr><td bgcolor="#efefef"><b>users</b></td></tr><tr><td>id</td><td>int</td></tr><tr><td>name</td><td>text</td></tr></table>>]; }
            b [label=<<table><tr><td>posts</td></tr><tr><td>user_id</td><td>int</td></tr></table>>];
            a -> b [label="fk"]; b -> c; }"##;
        let fonts = fonts::drawing(None);
        let (r, _) = raster_svg(&Decoded::from_text(dot), ImageFormat::Png, &fonts, true);
        let svg = r.unwrap().0.svg;
        let opt = fonts::usvg_options(&fonts);
        let whole = svg_trees(&svg, &opt, USVG_NODES).unwrap();
        assert_eq!(whole.len(), 1);
        let parts = svg_trees(&svg, &opt, 12).unwrap();
        assert!(parts.len() > 5, "{}", parts.len());
        let (w, h) = (
            whole[0].size().width() as u32,
            whole[0].size().height() as u32,
        );
        for p in &parts {
            assert_eq!(p.size(), whole[0].size());
        }
        let a = draw(&whole, w, h);
        assert!(a.iter().any(|&b| b != 0 && b != 255));
        assert_eq!(a, draw(&parts, w, h));
    }

    #[test]
    fn an_empty_page_is_what_go_writes() {
        // `digraph g { pad=0 }` as a table template: Go's `tbls doc` (er.format jpg) writes
        // this 0x0 JPEG for every table and exits 0; with png it writes empty files.
        let dot = "digraph g { pad=0 }";
        assert_eq!(
            render(dot, ImageFormat::Jpg, None).unwrap(),
            include_bytes!("go_empty.jpg").to_vec()
        );
        assert!(render(dot, ImageFormat::Png, None).unwrap().is_empty());
        assert_eq!(
            render("digraph g { pad=0; dpi=96 }", ImageFormat::Jpg, None).unwrap(),
            include_bytes!("go_empty.jpg").to_vec()
        );
        assert_eq!(&empty_jpeg(3, 0)[141..145], &[0, 0, 0, 3]);
    }

    #[test]
    fn a_drawing_over_usvg_node_limit_is_drawn() {
        // usvg refuses more than 1,000,000 nodes; cairo (go-graphviz) draws any number.
        let n = 1_000_100;
        let mut svg = String::with_capacity(n * 40 + 300);
        svg.push_str(r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<svg width="8" height="8" viewBox="0 0 8 8" xmlns="http://www.w3.org/2000/svg"><g id="graph0" transform="translate(0 0)"><polygon fill="white" points="0,0 8,0 8,8 0,8"/>"#);
        for i in 0..n {
            let x = i % 4;
            svg.push_str(&format!(r#"<rect x="{x}" y="{x}" width="1" height="1"/>"#));
        }
        svg.push_str("</g></svg>");
        let opt = usvg::Options::default();
        assert!(matches!(
            usvg::Tree::from_str(&svg, &opt),
            Err(usvg::Error::ParsingFailed(
                usvg::roxmltree::Error::NodesLimitReached
            ))
        ));
        let parts = svg_trees(&svg, &opt, USVG_NODES).unwrap();
        assert_eq!(parts.len(), 3);
        let small = r#"<svg width="8" height="8" viewBox="0 0 8 8" xmlns="http://www.w3.org/2000/svg"><g><polygon fill="white" points="0,0 8,0 8,8 0,8"/><rect x="0" y="0" width="1" height="1"/><rect x="1" y="1" width="1" height="1"/><rect x="2" y="2" width="1" height="1"/><rect x="3" y="3" width="1" height="1"/></g></svg>"#;
        let one = usvg::Tree::from_str(small, &opt).unwrap();
        let (w, h) = (one.size().width() as u32, one.size().height() as u32);
        assert_eq!(draw(&parts, w, h), draw(&[one], w, h));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod lexer_carry_tests {
    use super::{ImageFormat, LEXER_CARRY, after_graph_line, render_go};

    fn err(dot: &str) -> String {
        match render_go(dot.as_bytes(), ImageFormat::Svg, None) {
            Err(schema_rs::Error::Go(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    fn ok(dot: &str) {
        assert!(render_go(dot.as_bytes(), ImageFormat::Svg, None).is_ok());
    }

    /// The sequences of the go-graphviz 0.2.10 probe (one process, `graphviz.ParseBytes`
    /// per document): the rest of the closing brace's line after a successful parse is lexed
    /// first by the next one; a failed parse flushes it.
    #[test]
    fn carried_line_after_a_successful_parse_as_go() {
        LEXER_CARRY.with(|c| c.borrow_mut().clear());
        let bad = r#"digraph "o."Quoted N"" {}"#;
        let multi = "digraph g {\n a -> ;\n}\n";
        assert_eq!(err(bad), "syntax error in line 1 near 'Quoted'\n");
        ok("digraph g {\n a -> b;\n}\n");
        assert_eq!(err(bad), "syntax error in line 2 near 'Quoted'\n");
        assert_eq!(err(bad), "syntax error in line 1 near 'Quoted'\n");
        ok("digraph g {\n a -> b;\n}\n\n\n");
        assert_eq!(err(multi), "syntax error in line 3 near ';'\n");
        ok("digraph g {\n a -> b;\n}\n");
        ok("digraph g { a -> b; }");
        assert_eq!(err(bad), "syntax error in line 1 near 'Quoted'\n");
        ok("digraph g {\n a;\n} b -> c\n");
        assert_eq!(
            err("digraph g { a -> b; }"),
            "syntax error in line 1 near 'b'\n"
        );
    }

    #[test]
    fn rest_of_the_closing_line() {
        assert_eq!(after_graph_line(b"digraph g {\n a;\n}\n\n"), b"\n");
        assert_eq!(after_graph_line(b"digraph g { a; } "), b" ");
        assert_eq!(after_graph_line(b"digraph g { a; }"), b"");
        assert_eq!(
            after_graph_line(b"digraph g { subgraph s { a } } x\ny\n"),
            b" x\n"
        );
        assert_eq!(
            after_graph_line(b"digraph \"}\" { a [label=<<b>}</b>>]; /* } */ // }\n}\t\n"),
            b"\t\n"
        );
        assert_eq!(after_graph_line(b"digraph g {\n#}\n a\n}\n"), b"\n");
        assert_eq!(after_graph_line(b"digraph g { a"), b"");
    }
}
