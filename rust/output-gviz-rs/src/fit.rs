//! Keeps the bold table names of the PNG/JPG images inside the room the layout gave them.
//!
//! Graphviz has no metrics for the face `Arial Bold` and measures table names with Times'
//! (as C Graphviz 16.1.0 does without Pango, and as go-graphviz did): Arimo Bold is wider,
//! so a long name drawn with it would run into the `[BASE TABLE]` after it. A name whose
//! drawn width is larger than its room is condensed to fit (`textLength` with
//! `lengthAdjust="spacingAndGlyphs"`). Its room runs from its `x` to the next text on the
//! same line that is not blank, less [`GAP`] (the four `&nbsp;` between name and type may
//! be used), and is never less than the width the layout measured.

use crate::fonts::BOLD_FAMILY;
use resvg::usvg;

/// Space kept before the text after a name (about one space of the 14 pt type).
const GAP: f64 = 4.0;

/// One `<text>` element of the SVG Graphviz wrote.
struct TextEl {
    /// Byte range of the opening tag's name (`<text`), where an attribute can be added.
    tag_end: usize,
    x: f64,
    y: f64,
    bold: bool,
    blank: bool,
    size: f64,
    content: String,
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let k = format!(" {name}=\"");
    let i = tag.find(&k)? + k.len();
    let j = tag[i..].find('"')? + i;
    Some(tag[i..j].to_string())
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

fn texts(svg: &str) -> Vec<TextEl> {
    let mut v = Vec::new();
    let mut from = 0;
    while let Some(i) = svg[from..].find("<text ").map(|i| i + from) {
        let Some(close) = svg[i..].find('>').map(|j| j + i) else {
            break;
        };
        let tag = &svg[i..close];
        let end = svg[close..]
            .find("</text>")
            .map_or(close + 1, |j| j + close);
        let content = unescape(svg.get(close + 1..end).unwrap_or(""));
        let num = |n: &str| attr(tag, n).and_then(|s| s.parse::<f64>().ok());
        if let (Some(x), Some(y)) = (num("x"), num("y")) {
            v.push(TextEl {
                tag_end: i + "<text".len(),
                x,
                y,
                bold: attr(tag, "font-family").as_deref() == Some(BOLD_FAMILY)
                    && attr(tag, "text-anchor").as_deref() == Some("start"),
                blank: content.chars().all(|c| c.is_whitespace()),
                size: num("font-size").unwrap_or(14.0),
                content,
            });
        }
        from = close;
    }
    v
}

/// The raster SVG with every bold table name that is wider than its room condensed.
pub fn fit_bold_names(svg: &str, opt: &usvg::Options<'_>) -> String {
    let els = texts(svg);
    if !els.iter().any(|e| e.bold) {
        return svg.to_string();
    }
    // Mark the bold names, lay the text out once to read their drawn widths.
    let mut marked = String::with_capacity(svg.len() + els.len() * 24);
    let mut last = 0;
    for (i, e) in els.iter().enumerate().filter(|(_, e)| e.bold) {
        marked.push_str(&svg[last..e.tag_end]);
        marked.push_str(&format!(" id=\"tbls-fit-{i}\""));
        last = e.tag_end;
    }
    marked.push_str(&svg[last..]);
    let Ok(tree) = usvg::Tree::from_str(&marked, opt) else {
        return svg.to_string();
    };
    let mut out = String::with_capacity(svg.len() + 64);
    let mut last = 0;
    for (i, e) in els.iter().enumerate().filter(|(_, e)| e.bold) {
        let Some(usvg::Node::Text(t)) = tree.node_by_id(&format!("tbls-fit-{i}")) else {
            continue;
        };
        let drawn = f64::from(t.bounding_box().width());
        // Graphviz warns that it falls back to Times' metrics: captured and dropped.
        let (w1, _) = graphviz_pure_core::diag::capture(|| {
            graphviz_pure_core::font::estimate_text_width_1pt(BOLD_FAMILY, &e.content, false, false)
        });
        let measured = e.size * w1;
        let next = els[i + 1..]
            .iter()
            .take_while(|n| n.y == e.y && n.x >= e.x)
            .find(|n| !n.blank)
            .map(|n| n.x - e.x - GAP);
        let room = next.map_or(measured, |n| n.max(measured));
        if drawn > room && room > 0.0 {
            out.push_str(&svg[last..e.tag_end]);
            out.push_str(&format!(
                " textLength=\"{room:.2}\" lengthAdjust=\"spacingAndGlyphs\""
            ));
            last = e.tag_end;
        }
    }
    out.push_str(&svg[last..]);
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
