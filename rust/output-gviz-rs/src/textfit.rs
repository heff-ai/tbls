//! Where every drawn text of a PNG/JPG lies relative to the box the layout gave it (for the
//! tests and the review of ADR-014; tbls does not call it).
//!
//! The raster SVG is laid out with usvg exactly as it is drawn. For each `<text>`: its
//! advance box (usvg's text bounding box: from the anchor over the sum of the advances,
//! the font's ascent to descent) and its ink box (the glyph outlines, synthetic bold
//! stroke included). Its container is the smallest table cell (a polygon of a node) that
//! holds the centre of its advance box, or the box of the head/tail label it belongs to.

use crate::fonts::{self, CustomFont};
use crate::labels;
use crate::measure::Measurer;
use crate::render::{self, ImageFormat};
use graphviz_pure_core::font::with_text_measurer;
use resvg::usvg;
use schema_rs::{Error, Result};
use std::rc::Rc;

/// An axis-aligned box in the SVG's user space (y down).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bounds {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

impl Bounds {
    fn contains(&self, x: f64, y: f64) -> bool {
        x >= self.x0 && x <= self.x1 && y >= self.y0 && y <= self.y1
    }

    fn area(&self) -> f64 {
        (self.x1 - self.x0) * (self.y1 - self.y0)
    }

    /// How far `inner` reaches out of `self` (0 when it is inside).
    fn overflow(&self, inner: &Bounds) -> f64 {
        [
            self.x0 - inner.x0,
            inner.x1 - self.x1,
            self.y0 - inner.y0,
            inner.y1 - self.y1,
            0.0,
        ]
        .into_iter()
        .fold(0.0, f64::max)
    }

    /// The overlap of two boxes in both directions (0 when they do not overlap).
    fn intersection(&self, o: &Bounds) -> (f64, f64) {
        (
            (self.x1.min(o.x1) - self.x0.max(o.x0)).max(0.0),
            (self.y1.min(o.y1) - self.y0.max(o.y0)).max(0.0),
        )
    }

    fn from_rect(r: usvg::Rect) -> Self {
        Bounds {
            x0: f64::from(r.left()),
            y0: f64::from(r.top()),
            x1: f64::from(r.right()),
            y1: f64::from(r.bottom()),
        }
    }
}

/// The box a text was laid out in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Container {
    /// A table cell (a polygon of a node).
    Cell(Bounds),
    /// A head or tail label (its HTML table, cell padding included).
    Label(Bounds),
    /// None found.
    None,
}

/// One drawn text.
#[derive(Debug, Clone)]
pub struct TextFit {
    pub text: String,
    pub font_family: String,
    pub font_size: f64,
    pub container: Container,
    /// Advance box (anchor to the end of the last advance, ascent to descent).
    pub advance: Bounds,
    /// Ink box of the glyphs, `None` for a text without ink (spaces).
    pub ink: Option<Bounds>,
    /// How far the advance box (horizontally) or the ink box (vertically) reaches out of
    /// the container.
    pub overflow: f64,
}

/// The texts of the PNG/JPG of `dot` drawn with `font` (or the bundled faces).
pub fn check(dot: &str, format: ImageFormat, font: Option<&CustomFont>) -> Result<Vec<TextFit>> {
    let fonts = fonts::drawing(font);
    let (raster, g) = render::raster_svg(
        &graphviz_pure_core::charset::Decoded::from_text(dot),
        format,
        &fonts,
        true,
    )
    .0?;
    let (label_boxes, _) = graphviz_pure_core::diag::capture(|| {
        with_text_measurer(Rc::new(Measurer::new(&fonts)), || labels::label_boxes(&g))
    });
    let label_boxes: Vec<Bounds> = label_boxes
        .into_iter()
        .map(|[llx, lly, urx, ury]| Bounds {
            x0: llx,
            y0: -ury,
            x1: urx,
            y1: -lly,
        })
        .collect();

    // Tag every <text>, and collect the cells of the nodes.
    let svg = &raster.svg;
    let mut tagged = String::with_capacity(svg.len() + 4096);
    let mut cells: Vec<Bounds> = Vec::new();
    let mut texts: Vec<(String, String, f64, bool)> = Vec::new();
    let mut in_node = false;
    for line in svg.split_inclusive('\n') {
        if line.starts_with("<g ") {
            in_node = line.contains("class=\"node\"");
        }
        if in_node
            && line.starts_with("<polygon ")
            && let Some(b) = polygon_bounds(line)
        {
            cells.push(b);
        }
        if let Some(rest) = line.strip_prefix("<text") {
            let tag = line.split('>').next().unwrap_or("");
            let content = line
                .split_once('>')
                .and_then(|(_, r)| r.rsplit_once("</text>"))
                .map_or("", |(c, _)| c);
            let family = fonts::tag_attr(tag, "font-family").unwrap_or("");
            let size = fonts::tag_attr(tag, "font-size")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(14.0);
            tagged.push_str(&format!("<text id=\"tbls-fit-{}\"", texts.len()));
            tagged.push_str(rest);
            texts.push((unescape(content), family.to_string(), size, in_node));
        } else {
            tagged.push_str(line);
        }
    }
    let opt = fonts::usvg_options(&fonts);
    let tree = usvg::Tree::from_str(&tagged, &opt)
        .map_err(|e| Error::Go(format!("rasterizing the ER diagram: {e}")))?;
    let mut out = Vec::new();
    for (i, (text, font_family, font_size, in_node)) in texts.into_iter().enumerate() {
        let Some(usvg::Node::Text(t)) = tree.node_by_id(&format!("tbls-fit-{i}")) else {
            // usvg drops a text without ink (spaces): nothing is drawn.
            continue;
        };
        let advance = Bounds::from_rect(t.bounding_box());
        let ink = t.flattened().stroke_bounding_box();
        let ink = (ink.width() > 0.0 && ink.height() > 0.0).then(|| Bounds::from_rect(ink));
        let (cx, cy) = (
            (advance.x0 + advance.x1) / 2.0,
            (advance.y0 + advance.y1) / 2.0,
        );
        let container = if in_node {
            cells
                .iter()
                .filter(|c| c.contains(cx, cy))
                .min_by(|a, b| a.area().total_cmp(&b.area()))
                .map_or(Container::None, |c| Container::Cell(*c))
        } else {
            label_boxes
                .iter()
                .filter(|c| c.contains(cx, cy))
                .min_by(|a, b| a.area().total_cmp(&b.area()))
                .map_or(Container::None, |c| Container::Label(*c))
        };
        let overflow = match container {
            Container::Cell(c) | Container::Label(c) => {
                let horizontal = Bounds {
                    y0: c.y0,
                    y1: c.y1,
                    ..advance
                };
                let vertical = ink.map_or(0.0, |k| {
                    c.overflow(&Bounds {
                        x0: c.x0,
                        x1: c.x1,
                        ..k
                    })
                });
                c.overflow(&horizontal).max(vertical)
            }
            Container::None => f64::INFINITY,
        };
        out.push(TextFit {
            text,
            font_family,
            font_size,
            container,
            advance,
            ink,
            overflow,
        });
    }
    Ok(out)
}

/// Pairs of texts (indexes into `fits`) whose ink overlaps by more than `eps` in both
/// directions.
pub fn ink_overlaps(fits: &[TextFit], eps: f64) -> Vec<(usize, usize)> {
    let mut v = Vec::new();
    for (i, a) in fits.iter().enumerate() {
        for (j, b) in fits.iter().enumerate().skip(i + 1) {
            if let (Some(x), Some(y)) = (a.ink, b.ink) {
                let (w, h) = x.intersection(&y);
                if w > eps && h > eps {
                    v.push((i, j));
                }
            }
        }
    }
    v
}

fn polygon_bounds(line: &str) -> Option<Bounds> {
    let pts = fonts::tag_attr(line, "points")?;
    let mut b: Option<Bounds> = None;
    for p in pts.split_whitespace() {
        let (x, y) = p.split_once(',')?;
        let (x, y) = (x.parse::<f64>().ok()?, y.parse::<f64>().ok()?);
        b = Some(match b {
            None => Bounds {
                x0: x,
                y0: y,
                x1: x,
                y1: y,
            },
            Some(b) => Bounds {
                x0: b.x0.min(x),
                y0: b.y0.min(y),
                x1: b.x1.max(x),
                y1: b.y1.max(y),
            },
        });
    }
    b
}

/// XML text with the entities Graphviz writes decoded.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(j) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let ent = &tail[1..j];
        let c = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &tail[j + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_graphviz_entities() {
        assert_eq!(unescape("a&amp;b&#45;&gt;&#x41;&bogus"), "a&b->A&bogus");
    }
}
