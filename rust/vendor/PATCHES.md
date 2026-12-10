# Vendored crates and their patches

Crates of crates.io that the port patches, wired with `[patch.crates-io]`. Cargo reads
`[patch]` only from the root manifest of a build, so every manifest that is built as a root
and reaches the patched crate carries the same entry:

| manifest | why |
|---|---|
| `rust/output-gviz-rs/Cargo.toml` | its own builds and tests |
| `rust/cmd-rs/Cargo.toml` | its own builds and tests (depends on output-gviz-rs) |
| `rust/app/Cargo.toml` | the `tbls` front door (`[workspace]` root; also what rust-anything builds) |

A build without the entry does not compile (`graphviz_pure_core::font::with_text_measurer`
is missing in the crates.io release), so a root that misses it fails loudly instead of
drawing unmeasured text. `cargo tree -i graphviz-pure-core` shows the path source.

Each crate is the crates.io release unpacked unchanged (its `Cargo.toml` as published,
`LICENSE`, `LICENSES/`, `NOTICE`, `README.md`, `.cargo_vcs_info.json` kept; only the
registry marker `.cargo-ok` dropped), plus the changes below. Its own lint attributes stay
(`unsafe_code = "forbid"`).

## graphviz-pure-core 1.2.0 (EPL-2.0 AND MIT)

Upstream: https://github.com/graphviz-pure/graphviz-pure, commit
234fc35f116bceca2c34579879a6e6893112ccf8 (`crates/graphviz-pure-core`).

### 1. Pluggable text measurer (`src/font.rs`, the only file changed)

Why: graphviz-pure measures every text span with Graphviz's built-in metric tables
(`estimate_textspan_size`; C Graphviz without a `gvtextlayout` plugin): `Arial` with
Arial's widths, unknown faces (tbls' `Arial Bold`) with Times', and each byte of a UTF-8
character as a space. tbls draws its PNG/JPG with real fonts (`er.font`, or bundled Arimo),
so text measured that way overran its cells (ADR-014). C Graphviz solves this with the
Pango text-layout plugin; graphviz-pure 1.2.0 has no such hook.

What: `estimate_text_size_styled`, through which every text size passes (node and HTML
labels incl. table cells, edge, head/tail and x labels via `make_simple_label`/`storeline`,
HTML spans in `graphviz-pure-geom`'s `html_label.rs`, xdot text), asks a measurer for the
width when one is installed on the current thread, and uses the built-in tables otherwise
or when the measurer returns `None` (or a width that is not finite and non-negative).
New public items: trait `font::TextMeasurer` (`text_width(text, font_name, font_size, bold,
italic) -> Option<f64>`) and `font::with_text_measurer(Rc<dyn TextMeasurer>, f)`, which
installs it for the duration of `f` and restores the previous one afterwards (also on
panic, through a drop guard). The height stays `font_size * LINESPACING`: the HTML-label
code in graphviz-pure-geom derives the baseline from it (`yoffset_layout`,
`yoffset_centerline`, a `debug_assert` on the height), so changing it would need a patch of
that crate as well.

Default output: without a measurer the code path is the 1.2.0 one, so every output is
byte identical to graphviz-pure 1.2.0 (checked: the 284 recorded SVG diagrams of
`output-gviz-rs` are unchanged, `tests/raster.rs` `svg_is_unchanged_by_the_patch`).

Diff (against the crates.io release):

```diff
@@ -915,7 +915,11 @@
     bold: bool,
     italic: bool,
 ) -> (f64, f64) {
-    let width = font_size * estimate_text_width_1pt(font_name, text, bold, italic);
+    // tbls patch (PATCHES.md): a measurer set with `with_text_measurer` gives the width.
+    let width = match measured_text_width(text, font_name, font_size, bold, italic) {
+        Some(width) => width,
+        None => font_size * estimate_text_width_1pt(font_name, text, bold, italic),
+    };
     let height = font_size * LINESPACING;
     // textspan_size: with no text layout plugin, estimate_textspan_size resolves every font
     if crate::diag::verbose_on() && crate::diag::reporting() && crate::diag::emit_once(font_name) {
@@ -926,6 +930,58 @@
     (width, height)
 }
 
+/// tbls patch (PATCHES.md): measures text with real fonts instead of the built-in metric
+/// tables, the role of a `gvtextlayout` plugin (Pango) in C Graphviz. Only the width is
+/// replaced; the height stays `font_size * LINESPACING`, which the HTML-label code assumes.
+pub trait TextMeasurer {
+    /// The advance width in points of `text` (one line, entities already decoded) set in
+    /// `font_name` at `font_size` points, `bold`/`italic` from HTML `<B>`/`<I>`. `None`
+    /// measures it with the built-in tables.
+    fn text_width(
+        &self,
+        text: &str,
+        font_name: &str,
+        font_size: f64,
+        bold: bool,
+        italic: bool,
+    ) -> Option<f64>;
+}
+
+thread_local! {
+    static TEXT_MEASURER: std::cell::RefCell<Option<Rc<dyn TextMeasurer>>> =
+        const { std::cell::RefCell::new(None) };
+}
+
+/// tbls patch (PATCHES.md): runs `f` (a parse and layout on this thread) with every text
+/// span measured by `measurer`; the previous measurer (normally none) is restored after,
+/// also when `f` panics. Without a measurer the built-in tables measure, as in 1.2.0.
+pub fn with_text_measurer<R>(measurer: Rc<dyn TextMeasurer>, f: impl FnOnce() -> R) -> R {
+    struct Restore(Option<Rc<dyn TextMeasurer>>);
+    impl Drop for Restore {
+        fn drop(&mut self) {
+            let previous = self.0.take();
+            TEXT_MEASURER.with(|m| *m.borrow_mut() = previous);
+        }
+    }
+    let previous = TEXT_MEASURER.with(|m| m.borrow_mut().replace(measurer));
+    let _restore = Restore(previous);
+    f()
+}
+
+/// The width the current [`TextMeasurer`] gives, if one is set and it gives a usable one.
+fn measured_text_width(
+    text: &str,
+    font_name: &str,
+    font_size: f64,
+    bold: bool,
+    italic: bool,
+) -> Option<f64> {
+    let measurer = TEXT_MEASURER.with(|m| m.borrow().clone())?;
+    measurer
+        .text_width(text, font_name, font_size, bold, italic)
+        .filter(|w| w.is_finite() && *w >= 0.0)
+}
+
 /// Kind of graph object a label belongs to, deciding which `strdup_and_subst_obj0`
 /// substitutions are available.
 #[derive(Debug, Clone, Copy, PartialEq, Eq)]
```

Upstream: a feature request for an equivalent public API (ideally a full text-layout
hook returning width, height and baseline offsets, like C's `gvtextlayout` plugin) is
drafted in `rust/research/graphviz-pure-review.md`, section "er.font measured layout".
When a release has it, drop this vendored copy and the three `[patch]` entries.
