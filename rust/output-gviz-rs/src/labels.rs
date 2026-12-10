//! Keeps edge tail and head labels off the tables (render time only; the DOT is unchanged).
//!
//! Graphviz places a `taillabel` without `labelangle`/`labeldistance` with its external
//! label placer (`addXLabels`, `lib/label/xlabels.c`), which avoids the nodes' bounding
//! boxes. tbls' table nodes are `shape=none` with `margin=0.6`: their box is the HTML
//! table plus 43.2 pt on every side, and every edge ends at a port on the table's border,
//! inside that box. So every candidate position of a label next to its port overlaps the
//! box, the placer falls back to the candidate with the smallest overlap area, and when
//! several candidates tie (all of them fully inside the margin) the choice depends on how
//! the areas are rounded. Graphviz 16 rounds the rectangles (`Rect_t` became `double`,
//! `objp2rect` uses `round`), 12 truncated them (`int`): in a few diagrams 16 picks the
//! first candidate, above-left of the port, which lies on the table's text. This is C
//! Graphviz 16.1.0's own result (graphviz-pure is byte identical to it).
//!
//! After the layout, a label whose text reaches a table's text area (the HTML table
//! without the margin, inset by its cell padding) is moved to the first free position of
//! Graphviz's own candidates (`xladjust`'s order: every position where the label touches
//! its port). Free means: the label's text is not over any table or another label's text,
//! and the label stays inside the drawing (the canvas does not change); a position no edge
//! crosses is preferred. A label with no free candidate (long foreign key definitions
//! between close tables, which Graphviz 12 overlapped too) stays where Graphviz put it, as
//! does every label that is not over a table's text, so the other diagrams stay byte
//! identical to graphviz-pure's output. Over the 306 recorded diagrams this moves 37
//! labels in 35 images.

use graphviz_pure_core::charset::Charset;
use graphviz_pure_core::font::LabelSubstContext;
use graphviz_pure_core::{BoundingBox, Graph, Point};
use graphviz_pure_geom::html_label::make_html_label;

/// Inset of the text in tbls' edge label (`<table cellpadding="5" border="0"
/// cellborder="0">`: cellpadding 5 plus the default cellspacing 2).
const TEXT_INSET: f64 = 7.0;

/// Inset of the text in tbls' table cells (`cellpadding="6"` plus the 1 pt cell border).
/// A label that only crosses a table's border or cell padding, which Graphviz 12 did too,
/// is left alone; one whose text reaches the table's text is moved.
const CELL_TEXT_INSET: f64 = 7.0;

#[derive(Debug, Clone, Copy, PartialEq)]
struct Rect {
    llx: f64,
    lly: f64,
    urx: f64,
    ury: f64,
}

impl Rect {
    fn centered(c: Point, w: f64, h: f64) -> Rect {
        Rect {
            llx: c.x - w / 2.0,
            lly: c.y - h / 2.0,
            urx: c.x + w / 2.0,
            ury: c.y + h / 2.0,
        }
    }

    fn inset(&self, d: f64) -> Rect {
        let dx = d.min((self.urx - self.llx) / 2.0);
        let dy = d.min((self.ury - self.lly) / 2.0);
        Rect {
            llx: self.llx + dx,
            lly: self.lly + dy,
            urx: self.urx - dx,
            ury: self.ury - dy,
        }
    }

    /// Overlap with a positive area (touching edges do not count).
    fn overlaps(&self, o: &Rect) -> bool {
        self.llx < o.urx && o.llx < self.urx && self.lly < o.ury && o.lly < self.ury
    }

    fn inside(&self, bb: &BoundingBox) -> bool {
        self.llx >= bb.ll.x && self.lly >= bb.ll.y && self.urx <= bb.ur.x && self.ury <= bb.ur.y
    }

    fn contains(&self, p: Point) -> bool {
        p.x > self.llx && p.x < self.urx && p.y > self.lly && p.y < self.ury
    }

    /// Whether the segment a-b crosses the rectangle (Liang-Barsky clipping).
    fn crossed_by(&self, a: Point, b: Point) -> bool {
        if self.contains(a) || self.contains(b) {
            return true;
        }
        let (dx, dy) = (b.x - a.x, b.y - a.y);
        let (mut t0, mut t1) = (0.0f64, 1.0f64);
        for (p, q) in [
            (-dx, a.x - self.llx),
            (dx, self.urx - a.x),
            (-dy, a.y - self.lly),
            (dy, self.ury - a.y),
        ] {
            if p == 0.0 {
                if q <= 0.0 {
                    return false;
                }
                continue;
            }
            let r = q / p;
            if p < 0.0 {
                t0 = t0.max(r);
            } else {
                t1 = t1.min(r);
            }
            if t0 >= t1 {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Tail,
    Head,
}

struct Label {
    edge: usize,
    end: End,
    anchor: Point,
    rect: Rect,
    /// The label draws no text (`er.hideDef`): nothing to keep off the tables.
    empty: bool,
}

fn attr<'a>(g: &'a Graph, e: usize, keys: &[&str]) -> Option<(&'a String, bool)> {
    let ed = g.edges.get(e)?;
    for k in keys {
        if let Some(v) = ed.attrs.get(*k) {
            return Some((v, ed.attrs.is_html(k)));
        }
        if let Some(v) = g.edge_defaults.get(*k) {
            return Some((v, g.edge_defaults.is_html(k)));
        }
    }
    None
}

fn number(v: Option<(&String, bool)>, default: f64) -> f64 {
    v.and_then(|(s, _)| s.trim().parse::<f64>().ok())
        .filter(|f| f.is_finite())
        .unwrap_or(default)
}

/// Whether an HTML label has any text outside its tags.
fn has_text(html: &str) -> bool {
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag && !c.is_whitespace() => return true,
            _ => {}
        }
    }
    false
}

/// The size of an HTML head/tail label as the layout made it (`make_label` with the
/// edge's `labelfontname`/`labelfontsize`, which default to `fontname`/`fontsize`).
fn label_size(g: &Graph, e: usize, key: &str) -> Option<(f64, f64)> {
    let (text, html) = attr(g, e, &[key])?;
    if !html {
        return None;
    }
    let font =
        attr(g, e, &["labelfontname", "fontname"]).map_or("Times-Roman", |(s, _)| s.as_str());
    let size = number(attr(g, e, &["labelfontsize", "fontsize"]), 14.0);
    let ctx = LabelSubstContext::for_node("");
    let (lay, _) = graphviz_pure_core::diag::capture(|| {
        make_html_label(text, &ctx, font, size, None, None, Charset::Utf8)
    });
    lay.label.as_ref()?;
    Some((lay.dimen.x, lay.dimen.y))
}

/// The visible part of each node: its box without the `margin` (the HTML table).
fn tables(g: &Graph) -> Vec<Rect> {
    g.nodes
        .iter()
        .map(|n| {
            let m = n
                .attrs
                .get("margin")
                .or_else(|| g.node_defaults.get("margin"))
                .map(String::as_str)
                .unwrap_or("");
            let mut it = m.split(',').map(|s| s.trim().parse::<f64>().ok());
            let mx = it.next().flatten().filter(|f| f.is_finite() && *f > 0.0);
            let my = it
                .next()
                .flatten()
                .filter(|f| f.is_finite() && *f > 0.0)
                .or(mx);
            let (mx, my) = (mx.unwrap_or(0.0) * 72.0, my.unwrap_or(0.0) * 72.0);
            let (w, h) = (n.width * 72.0, n.height * 72.0);
            Rect::centered(n.pos, (w - 2.0 * mx).max(0.0), (h - 2.0 * my).max(0.0))
        })
        .collect()
}

/// Points along every edge's splines (control polygons flattened by sampling).
fn edge_polylines(g: &Graph) -> Vec<Vec<Point>> {
    let mut out = Vec::new();
    for e in &g.edges {
        for seg in &e.spline.segments {
            let mut pts = Vec::new();
            let p = &seg.points;
            let mut i = 0;
            while i + 3 < p.len() {
                for k in 0..=16 {
                    let t = f64::from(k) / 16.0;
                    let u = 1.0 - t;
                    let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
                    pts.push(Point {
                        x: a * p[i].x + b * p[i + 1].x + c * p[i + 2].x + d * p[i + 3].x,
                        y: a * p[i].y + b * p[i + 1].y + c * p[i + 2].y + d * p[i + 3].y,
                    });
                }
                i += 3;
            }
            if let (Some(s), Some(f)) = (seg.start_arrow, p.first()) {
                out.push(vec![s, *f]);
            }
            if let (Some(e), Some(l)) = (seg.end_arrow, p.last()) {
                out.push(vec![*l, e]);
            }
            out.push(pts);
        }
    }
    out
}

fn labels(g: &Graph) -> Vec<Label> {
    let mut out = Vec::new();
    for (i, e) in g.edges.iter().enumerate() {
        for (end, place, key) in [
            (End::Tail, e.layout.tail_label, "taillabel"),
            (End::Head, e.layout.head_label, "headlabel"),
        ] {
            let Some(place) = place.filter(|p| p.set) else {
                continue;
            };
            let Some((w, h)) = label_size(g, i, key) else {
                continue;
            };
            let empty = attr(g, i, &[key]).is_none_or(|(t, _)| !has_text(t));
            let anchor = match end {
                End::Tail => e.spline.segments.first().and_then(|s| {
                    if s.sflag != 0 {
                        s.start_arrow
                    } else {
                        s.points.first().copied()
                    }
                }),
                End::Head => e.spline.segments.last().and_then(|s| {
                    if s.eflag != 0 {
                        s.end_arrow
                    } else {
                        s.points.last().copied()
                    }
                }),
            };
            let Some(anchor) = anchor else {
                continue;
            };
            out.push(Label {
                edge: i,
                end,
                anchor,
                rect: Rect::centered(place.pos, w, h),
                empty,
            });
        }
    }
    out
}

/// The box of every head/tail label with text, as `[llx, lly, urx, ury]` in Graphviz's
/// coordinates (y up), measured like the layout measured it (call it under the same text
/// measurer).
pub(crate) fn label_boxes(g: &Graph) -> Vec<[f64; 4]> {
    labels(g)
        .into_iter()
        .filter(|l| !l.empty)
        .map(|l| [l.rect.llx, l.rect.lly, l.rect.urx, l.rect.ury])
        .collect()
}

/// The positions Graphviz's `xladjust` tries for a label of size `w` x `h` at a point
/// anchor, as label centers, in its order: left of the anchor (above, beside, below),
/// right of it (the same), then sliding along the top edge and back along the bottom
/// edge in steps of `w / 8`. In every one the label touches the anchor.
fn candidates(a: Point, w: f64, h: f64) -> Vec<Point> {
    let p = |k: i32, dy: f64| Point {
        x: a.x - w / 2.0 + f64::from(k) * w / 8.0,
        y: a.y + dy,
    };
    let mut v = Vec::new();
    for k in [0, 8] {
        for dy in [h / 2.0, 0.0, -h / 2.0] {
            v.push(p(k, dy));
        }
    }
    v.extend((1..8).map(|k| p(k, h / 2.0)));
    v.extend((1..8).rev().map(|k| p(k, -h / 2.0)));
    v
}

/// Moves the head/tail labels whose text overlaps a table; returns how many moved.
pub fn keep_labels_off_tables(g: &mut Graph) -> usize {
    let tables = tables(g);
    let mut labels = labels(g);
    if labels.is_empty() {
        return 0;
    }
    let edges = edge_polylines(g);
    let bb = g.bb;
    let mut moved = 0;
    for i in 0..labels.len() {
        let text = labels[i].rect.inset(TEXT_INSET);
        if labels[i].empty
            || !tables
                .iter()
                .any(|t| t.inset(CELL_TEXT_INSET).overlaps(&text))
        {
            continue;
        }
        let (w, h) = (
            labels[i].rect.urx - labels[i].rect.llx,
            labels[i].rect.ury - labels[i].rect.lly,
        );
        let a = labels[i].anchor;
        // (crossed by an edge, candidate order, center)
        let mut best: Option<(bool, usize, Point)> = None;
        for (n, c) in candidates(a, w, h).into_iter().enumerate() {
            let r = Rect::centered(c, w, h);
            let t = r.inset(TEXT_INSET);
            if !r.inside(&bb) || tables.iter().any(|tb| tb.overlaps(&t)) {
                continue;
            }
            if labels
                .iter()
                .enumerate()
                .any(|(o, l)| o != i && l.rect.inset(TEXT_INSET).overlaps(&t))
            {
                continue;
            }
            let crossed = edges
                .iter()
                .any(|pl| pl.windows(2).any(|s| t.crossed_by(s[0], s[1])));
            if best.is_none_or(|(bc, bn, _)| (crossed, n) < (bc, bn)) {
                best = Some((crossed, n, c));
            }
        }
        let Some((_, _, c)) = best else {
            continue;
        };
        labels[i].rect = Rect::centered(c, w, h);
        let lay = &mut g.edges[labels[i].edge].layout;
        let slot = match labels[i].end {
            End::Tail => &mut lay.tail_label,
            End::Head => &mut lay.head_label,
        };
        if let Some(p) = slot.as_mut() {
            p.pos = c;
            moved += 1;
        }
    }
    moved
}

/// Head/tail labels with text in a laid-out graph, for reports and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LabelStats {
    /// Labels that draw text.
    pub labels: usize,
    /// Of those, labels whose text reaches a table's text area.
    pub over_table_text: usize,
    /// Labels whose text overlaps another label's text.
    pub over_label_text: usize,
    /// Labels whose text an edge crosses.
    pub crossed_by_edge: usize,
}

/// [`LabelStats`] of a laid-out graph.
pub fn stats(g: &Graph) -> LabelStats {
    let tables = tables(g);
    let labels = labels(g);
    let edges = edge_polylines(g);
    let mut st = LabelStats::default();
    for (i, l) in labels.iter().enumerate() {
        if l.empty {
            continue;
        }
        st.labels += 1;
        let t = l.rect.inset(TEXT_INSET);
        if tables
            .iter()
            .any(|tb| tb.inset(CELL_TEXT_INSET).overlaps(&t))
        {
            st.over_table_text += 1;
        }
        if labels
            .iter()
            .enumerate()
            .any(|(o, m)| o != i && !m.empty && m.rect.inset(TEXT_INSET).overlaps(&t))
        {
            st.over_label_text += 1;
        }
        if edges
            .iter()
            .any(|pl| pl.windows(2).any(|s| t.crossed_by(s[0], s[1])))
        {
            st.crossed_by_edge += 1;
        }
    }
    st
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn segment_crossing() {
        let r = Rect {
            llx: 0.0,
            lly: 0.0,
            urx: 10.0,
            ury: 10.0,
        };
        let p = |x, y| Point { x, y };
        assert!(r.crossed_by(p(-5.0, 5.0), p(15.0, 5.0)));
        assert!(!r.crossed_by(p(-5.0, 15.0), p(15.0, 15.0)));
        assert!(r.crossed_by(p(5.0, 5.0), p(50.0, 50.0)));
        assert!(!r.crossed_by(p(-5.0, -5.0), p(-1.0, 20.0)));
    }
}
