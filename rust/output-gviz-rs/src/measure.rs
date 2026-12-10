//! Text measured with the fonts a raster image is drawn with (ADR-014).
//!
//! Graphviz sizes every text span (table cells, edge, head and tail labels) with built-in
//! metric tables: `Arial` with Arial's, `Arial Bold` (no table of that name) with Times',
//! and every byte of a UTF-8 character as a space. That is right for the SVG, which a
//! viewer draws with its own fonts and which stays as Graphviz writes it. The PNG/JPG are
//! drawn here, with known fonts ([`crate::fonts::Drawing`]), so their layout measures each
//! span with those fonts instead: [`Measurer`] is installed as graphviz-pure's text
//! measurer (`graphviz_pure_core::font::with_text_measurer`, a patch of the vendored
//! graphviz-pure-core 1.2.0, `rust/vendor/PATCHES.md`) around the layout.
//!
//! A span is measured by laying it out with usvg exactly as it will be drawn: a `<text>`
//! with the attributes Graphviz's SVG renderer writes for that font, size and HTML
//! `<B>`/`<I>` flags, the content escaped as that renderer escapes it (a space after a
//! space becomes U+00A0), restyled by [`crate::fonts::style_text`], with the same font
//! database, fallback and shaping (harfrust, kerning) resvg draws with. The width is the
//! sum of the advances (usvg's text bounding box), which is what the drawn text occupies
//! from its anchor.

use crate::fonts::{self, Drawing};
use graphviz_pure_core::font::{TextMeasurer, translate_postscript_fontname};
use resvg::usvg;
use std::cell::RefCell;
use std::collections::HashMap;

type Key = (String, String, u64, bool, bool);

/// Measures text spans with a [`Drawing`]'s fonts (see the module documentation).
pub struct Measurer {
    opt: usvg::Options<'static>,
    bold: fonts::Bold,
    cache: RefCell<HashMap<Key, Option<f64>>>,
}

impl Measurer {
    pub fn new(fonts: &Drawing) -> Self {
        Measurer {
            opt: fonts::usvg_options(fonts),
            bold: fonts.bold,
            cache: RefCell::new(HashMap::new()),
        }
    }

    /// The advance width of `text` drawn as Graphviz's SVG renderer writes it, `None` when
    /// usvg cannot lay it out.
    fn measure(
        &self,
        text: &str,
        font_name: &str,
        font_size: f64,
        bold: bool,
        italic: bool,
    ) -> Option<f64> {
        if text.chars().all(char::is_whitespace) {
            // usvg drops a text without ink; nothing of it is drawn either, its width only
            // places what follows: the advances of its characters, measured after a digit
            // without kerning.
            let with = self.probe(
                &format!("0{text}"),
                font_name,
                font_size,
                bold,
                italic,
                false,
            )?;
            let without = self.probe("0", font_name, font_size, bold, italic, false)?;
            return Some((with - without).max(0.0));
        }
        self.probe(text, font_name, font_size, bold, italic, true)
    }

    fn probe(
        &self,
        text: &str,
        font_name: &str,
        font_size: f64,
        bold: bool,
        italic: bool,
        kerning: bool,
    ) -> Option<f64> {
        let mut svg = probe_svg(text, font_name, font_size, bold, italic);
        if !kerning {
            svg = svg.replacen("<text ", "<text font-kerning=\"none\" ", 1);
        }
        let svg = fonts::style_text(&svg, self.bold);
        let tree = usvg::Tree::from_str(&svg, &self.opt).ok()?;
        let width = first_text(tree.root())?.bounding_box().width();
        Some(f64::from(width))
    }
}

impl TextMeasurer for Measurer {
    fn text_width(
        &self,
        text: &str,
        font_name: &str,
        font_size: f64,
        bold: bool,
        italic: bool,
    ) -> Option<f64> {
        if text.is_empty() {
            return Some(0.0);
        }
        if !(font_size.is_finite() && font_size > 0.0) {
            return None;
        }
        let key = (
            text.to_string(),
            font_name.to_string(),
            font_size.to_bits(),
            bold,
            italic,
        );
        if let Some(w) = self.cache.borrow().get(&key) {
            return *w;
        }
        let w = self.measure(text, font_name, font_size, bold, italic);
        self.cache.borrow_mut().insert(key, w);
        w
    }
}

fn first_text(g: &usvg::Group) -> Option<&usvg::Text> {
    g.children().iter().find_map(|n| match n {
        usvg::Node::Text(t) => Some(t.as_ref()),
        usvg::Node::Group(g) => first_text(g),
        _ => None,
    })
}

/// One `<text>` as Graphviz's SVG renderer (`svg_textspan`) writes the span, at the origin.
fn probe_svg(text: &str, font_name: &str, font_size: f64, bold: bool, italic: bool) -> String {
    let mut s = String::from(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">\
         <text xml:space=\"preserve\" text-anchor=\"start\" x=\"0\" y=\"0\"",
    );
    // The default `fontnames`: the PostScript alias's family, weight, stretch and style.
    let (mut weight, mut style) = (None, None);
    match translate_postscript_fontname(font_name) {
        Some(pa) => {
            s.push_str(&format!(" font-family=\"{}", xml_attr(pa.family)));
            if !pa.svg_font_family.is_empty() && pa.svg_font_family != pa.family {
                s.push_str(&format!(",{}", xml_attr(pa.svg_font_family)));
            }
            s.push('"');
            weight = pa.weight;
            style = pa.style;
            if let Some(w) = weight {
                s.push_str(&format!(" font-weight=\"{w}\""));
            }
            if let Some(st) = pa.stretch {
                s.push_str(&format!(" font-stretch=\"{st}\""));
            }
            if let Some(st) = style {
                s.push_str(&format!(" font-style=\"{st}\""));
            }
        }
        None => s.push_str(&format!(" font-family=\"{}\"", xml_attr(font_name))),
    }
    if bold && weight.is_none() {
        s.push_str(" font-weight=\"bold\"");
    }
    if italic && style.is_none() {
        s.push_str(" font-style=\"italic\"");
    }
    s.push_str(" font-size=\"");
    // The renderer prints the size with two decimals: the drawn size.
    let _ = graphviz_pure_core::cnum::fmt_f_into(&mut s, font_size, 2);
    s.push_str("\">");
    let mut prev = '\0';
    for c in text.chars() {
        match c {
            ' ' if prev == ' ' => s.push('\u{a0}'),
            '&' => s.push_str("&amp;"),
            '<' => s.push_str("&lt;"),
            '>' => s.push_str("&gt;"),
            '\n' => s.push_str("&#10;"),
            '\r' => s.push_str("&#13;"),
            c => s.push(c),
        }
        prev = c;
    }
    s.push_str("</text></svg>");
    s
}

fn xml_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn arimo_has_arial_widths() {
        let m = Measurer::new(&fonts::drawing(None));
        // Arimo is metric-compatible with Arial: "id " is 'i' 0.222 + 'd' 0.556 + ' ' 0.278 em.
        let w = m.text_width("id ", "Arial", 14.0, false, false).unwrap();
        assert!((w - 14.0 * (0.222 + 0.556 + 0.278)).abs() < 0.02, "{w}");
        assert_eq!(m.text_width("", "Arial", 14.0, false, false), Some(0.0));
        // Spaces count, also runs of them (drawn as U+00A0).
        let w4 = m.text_width("    ", "Arial", 14.0, false, false).unwrap();
        assert!((w4 - 4.0 * 14.0 * 0.278).abs() < 0.05, "{w4}");
        // Bold is wider than regular, and `Arial Bold` is Arimo Bold.
        let r = m.text_width("users", "Arial", 18.0, false, false).unwrap();
        let b = m
            .text_width("users", "Arial Bold", 18.0, false, false)
            .unwrap();
        let b2 = m.text_width("users", "Arial", 18.0, true, false).unwrap();
        assert!(b > r, "{b} {r}");
        assert!((b - b2).abs() < 1e-6, "{b} {b2}");
    }

    #[test]
    fn probe_is_graphviz_markup() {
        assert_eq!(
            probe_svg("a  b-<c>", "Arial", 14.0, true, false),
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\"><text \
             xml:space=\"preserve\" text-anchor=\"start\" x=\"0\" y=\"0\" font-family=\"Arial\" \
             font-weight=\"bold\" font-size=\"14.00\">a \u{a0}b-&lt;c&gt;</text></svg>"
        );
        assert!(
            probe_svg("x", "Helvetica-Bold", 10.0, false, false)
                .contains("font-family=\"Helvetica,sans-Serif\" font-weight=\"bold\"")
        );
    }
}
