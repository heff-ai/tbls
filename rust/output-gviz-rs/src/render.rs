//! DOT to SVG, PNG or JPG with graphviz-pure 1.2.0 (Graphviz 16.1.0 in pure Rust).
//!
//! The pipeline is `graphviz_pure::render_dot(dot, "dot", format)`'s (parse, `dot` layout,
//! render) with one step added after the layout: [`labels::keep_labels_off_tables`]. For
//! PNG and JPG the layout is drawn as the SVG Graphviz's cairo job would draw
//! (`GraphJobs::render_raster_svg_as`, what the graphviz-pure CLI does for `-Tpng`), then
//! rasterized with resvg and this crate's fonts ([`crate::fonts`]).

use crate::fit;
use crate::fonts::{self, CustomFont};
use crate::labels;
use graphviz_pure_core::charset::{self, Decoded};
use graphviz_pure_core::{GraphvizError, diag};
use graphviz_pure_layout::{LayoutEngine, LayoutOptions};
use graphviz_pure_render::OutputFormat;
use graphviz_pure_render::decoded;
use resvg::{tiny_skia, usvg};
use schema_rs::{Error, Result};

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

/// What a render step reports when graphviz-pure fails (Go's go-graphviz messages are not
/// reproduced; tbls' own DOT never makes Graphviz fail).
fn gv_error(e: GraphvizError) -> Error {
    Error::Unsupported(format!("graphviz-pure: {e}"))
}

/// The laid-out graph with the label fix applied, and the number of labels it moved.
fn layout(
    dot: &str,
    fix_labels: bool,
) -> std::result::Result<(graphviz_pure_core::Graph, usize), GraphvizError> {
    graphviz_pure_render::reset_render_state();
    let mut g = decoded::parse_dot(&Decoded::from_text(dot))?;
    let engine = match g.graph_attrs.get("layout") {
        Some(name) if !name.trim().is_empty() => LayoutEngine::parse(name.trim())?,
        _ => LayoutEngine::Dot,
    };
    decoded::layout_graph_in_run(&mut g, engine, &mut LayoutOptions::default())?;
    let moved = if fix_labels {
        labels::keep_labels_off_tables(&mut g)
    } else {
        0
    };
    Ok((g, moved))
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
    let (r, _diagnostics) = diag::capture(|| -> std::result::Result<String, GraphvizError> {
        let (g, _) = layout(dot, fix_labels)?;
        decoded::render_graph_named(&g, OutputFormat::Svg, "svg").map(text)
    });
    r.map_err(gv_error)
}

/// The number of head/tail labels the label fix moves in `dot` (for reports and tests).
pub fn moved_labels(dot: &str) -> Result<usize> {
    let (r, _) = diag::capture(|| layout(dot, true).map(|(_, n)| n));
    r.map_err(gv_error)
}

/// [`labels::LabelStats`] of `dot`'s layout, with or without the label fix.
pub fn label_stats(dot: &str, fix_labels: bool) -> Result<labels::LabelStats> {
    let (r, _) = diag::capture(|| layout(dot, fix_labels).map(|(g, _)| labels::stats(&g)));
    r.map_err(gv_error)
}

/// The SVG the raster images are drawn from, and the page size in points (the drawing's
/// bounding box plus `pad`, unrounded), and whether the graph set a `dpi`.
pub fn render_raster_svg(
    dot: &str,
    format: ImageFormat,
    fix_labels: bool,
) -> Result<(String, (f64, f64), bool)> {
    let name = match format {
        ImageFormat::Jpg => "jpg",
        _ => "png",
    };
    let (r, _diagnostics) = diag::capture(
        || -> std::result::Result<(String, (f64, f64), bool), GraphvizError> {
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
            let mut jobs = graphviz_pure_render::GraphJobs::new(&g);
            let svg = jobs.render_raster_svg_as(0, name).map(text)?;
            Ok((svg, page, explicit_dpi))
        },
    );
    r.map_err(gv_error)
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
    let (svg, page, explicit_dpi) = render_raster_svg(dot, format, fix_labels)?;
    let db = fonts::database(font);
    let opt = usvg::Options {
        fontdb: db,
        font_family: "Arimo".to_string(),
        // no `<image>` is resolved: neither a file nor a `data:` URL
        image_href_resolver: usvg::ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        ..usvg::Options::default()
    };
    let svg = fit::fit_bold_names(&svg, &opt);
    let tree = usvg::Tree::from_str(&svg, &opt)
        .map_err(|e| Error::Unsupported(format!("rasterizing the SVG: {e}")))?;
    // Graphviz's raster size: the page in points at 96 dpi, rounded (`ROUND` in
    // `init_job_pagination`), computed from the unrounded page (the SVG's width and height
    // are rounded to whole points). With an explicit dpi the SVG is already at that scale.
    let (mut w, mut h, mut scale) = if explicit_dpi {
        (
            f64::from(tree.size().width() * 0.75).round(),
            f64::from(tree.size().height() * 0.75).round(),
            0.75,
        )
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
        return Ok(Vec::new());
    }
    let mut pixmap = tiny_skia::Pixmap::new(w as u32, h as u32)
        .ok_or_else(|| Error::Unsupported("the drawing is too large to rasterize".into()))?;
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(scale as f32, scale as f32),
        &mut pixmap.as_mut(),
    );
    match format {
        ImageFormat::Jpg => encode_jpeg(&pixmap),
        _ => encode_png(&pixmap),
    }
}

fn encode_png(pixmap: &tiny_skia::Pixmap) -> Result<Vec<u8>> {
    let pixels: Vec<u8> = pixmap
        .pixels()
        .iter()
        .flat_map(|p| {
            let c = p.demultiply();
            [c.red(), c.green(), c.blue(), c.alpha()]
        })
        .collect();
    let mut data = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut data, pixmap.width(), pixmap.height());
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc
            .write_header()
            .map_err(|e| Error::Unsupported(format!("encoding the PNG: {e}")))?;
        writer
            .write_image_data(&pixels)
            .map_err(|e| Error::Unsupported(format!("encoding the PNG: {e}")))?;
    }
    Ok(data)
}

fn encode_jpeg(pixmap: &tiny_skia::Pixmap) -> Result<Vec<u8>> {
    let (w, h) = (pixmap.width(), pixmap.height());
    let (Ok(w16), Ok(h16)) = (u16::try_from(w), u16::try_from(h)) else {
        return Err(Error::Unsupported(format!(
            "a {w}x{h} JPEG is larger than the format allows"
        )));
    };
    // JPEG has no alpha: composite onto white, Graphviz's background.
    let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
    for p in pixmap.pixels() {
        let c = p.demultiply();
        let a = u32::from(c.alpha());
        let over = |v: u8| ((u32::from(v) * a + 255 * (255 - a) + 127) / 255) as u8;
        rgb.extend([over(c.red()), over(c.green()), over(c.blue())]);
    }
    let mut out = Vec::new();
    jpeg_encoder::Encoder::new(&mut out, 90)
        .encode(&rgb, w16, h16, jpeg_encoder::ColorType::Rgb)
        .map_err(|e| Error::Unsupported(format!("encoding the JPEG: {e}")))?;
    Ok(out)
}

/// Render `dot` in `format`.
pub fn render(dot: &str, format: ImageFormat, font: Option<&CustomFont>) -> Result<Vec<u8>> {
    match format {
        ImageFormat::Svg => render_svg(dot).map(String::into_bytes),
        _ => render_raster(dot, format, font),
    }
}
