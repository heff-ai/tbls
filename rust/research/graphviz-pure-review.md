# graphviz-pure 1.2.0 vs go-graphviz v0.2.10: review of every recorded ER diagram (2026-12-10)

Purpose: the acceptance check of ADR-009 ([DECISIONS.md](../DECISIONS.md)): before the fixtures
that hold ER diagrams are re-recorded from the Rust build, show for every recorded diagram that
the graphviz-pure 1.2.0 (Graphviz 16.1.0) rendering is semantically and visually equivalent to
the go-graphviz v0.2.10 (Graphviz 12.1.2 WASM) one, and list every difference for review.
Earlier byte comparison on 24 inputs: [graphviz-pure.md](graphviz-pure.md). No fixture, crate,
Go source or git state was changed by this review.

## Reviewer's conclusions (2026-12-10)

Decisions are in [DECISIONS.md](../DECISIONS.md) ADR-012: the 282 equivalent SVGs and the
upgrade-level changes are accepted; the 2 tail-label moves are accepted provisionally, pending a
check against C Graphviz 16.1.0; the PNGs are accepted as a correction once the port fixes the
bold-font fallback and honours `er.font`. Both open items were then resolved: see
"Fixes in output-gviz-rs" below (the moves are C Graphviz 16.1.0's own; the label overlap and
the fonts are fixed in the image path).

## Fixes in output-gviz-rs (2026-12-10, after the review)

The ADR-012 items were resolved in the new crate [output-gviz-rs](../output-gviz-rs/README.md)
(the gviz port). Summary: the tail-label moves are **C Graphviz 16.1.0's own behavior**
(not a graphviz-pure bug, so nothing was vendored or reported upstream); the readability
regression they caused is fixed on the tbls side, in the image path only; the PNG/JPG fonts
are fixed with resvg + fontdb and bundled Arimo; the PNG sizes now equal go-graphviz's.

### Tail labels: root cause

- Oracle: C Graphviz 16.1.0 and 12.1.2 built from source in the scratch dir (no Pango/cairo,
  with expat, `dot_static`; [c-oracle.sh.txt](graphviz-pure-review/c-oracle.sh.txt)), used only
  to compare, never linked or shipped.
  - C 16.1.0 `-Tsvg` equals graphviz-pure 1.2.0 byte for byte (after the version banner) on
    **306/306** recorded DOTs, the three moved tail labels included.
  - C 12.1.2 `-Tsvg` equals go-graphviz v0.2.10's SVG on **306/306**.
  So the move happened between upstream Graphviz 12.1.2 and 16.1.0.
- Mechanism (traced in both C versions with
  [c-oracle-xlabels-trace.patch.txt](graphviz-pure-review/c-oracle-xlabels-trace.patch.txt)):
  a `taillabel` without `labelangle`/`labeldistance` is placed by the external-label placer
  (`addXLabels` in `lib/common/postproc.c`, `xladjust` in `lib/label/xlabels.c`), which
  scores each candidate position around the port by its overlap area with the node boxes.
  tbls' nodes are `shape=none, margin=0.6`: the box is the HTML table plus 43.2 pt on every
  side, so the port (on the table border) lies 43.2 pt inside it. In `comment_stars.svg` the
  anchor of `Additional Relation` (97.39 x 26 pt) is (0, 549) and the `logs` box spans
  y 506.8..752: every candidate overlaps the box completely, area 2522 (97 x 26). The one
  difference is the rounding of the rectangles: 12.1.2 stores `Rect_t` as `int` (truncation),
  so the candidate centered below the port, at x -48.69, counts as 96 x 26 = 2496 and wins;
  16.1.0 made `Rect_t` `double` and `objp2rect`/`objplp2rect` call `round()`, the same
  candidate counts 98 x 26 = 2548, and the first candidate (left of the port, above it: on
  the `comment_star_id` row) is kept. The `dynamodb` move is the same tie. Both versions treat
  all candidates as equally bad; 12's good result was an accident of truncation.
- `doc-font` `users.png` (the third move, `FOREIGN KEY (user_id) REFERENCES users (id)`):
  12.1.2 drew it over `posts` too (on the `id`/`user_id` border), 16.1.0 on the
  `user_id`/`title` border. Not a regression; no free position exists next to that port
  (the table on the other side is close), so it is unchanged.
- Not a graphviz-pure bug: no patch and no upstream report. (Upstream Graphviz could treat a
  full tie better, but tbls cannot depend on that.)

### Tail labels: fix (render time; the DOT of `tbls out -t dot` is unchanged)

After the layout and before rendering, `output-gviz-rs` (`labels.rs`) checks every
head/tail label with text: if its text reaches a table's text area (the HTML table without
the margin, inset by the 7 pt cell padding), the label is moved to the first free position
among Graphviz's own `xladjust` candidates (all positions where the label touches its port,
in Graphviz's order): its text not over any table or another label's text, the label inside
the drawing (canvas unchanged), preferring positions no edge crosses. A label with no free
candidate is left alone. No render attribute could do this: `labelangle`/`labeldistance`
switch every label to fixed-angle placement (onto the tables), `forcelabels=false` drops
every label here (all overlap their node's box), and a smaller node `margin` changes every
layout.

Over all 306 recorded diagrams (crate tests `tests/svg.rs`):

| | before (graphviz-pure = C 16.1.0) | after (output-gviz-rs) |
|---|---:|---:|
| images byte identical to graphviz-pure | 306 | 271 (35 differ only in moved edge-label `<text>` x/y) |
| labels moved | | 37 (in 35 images) |
| labels with text | 620 | 620 |
| labels whose text is over a table's text | 193 | 156 |
| labels whose text is over another label's text | 0 | 0 |
| labels whose text an edge crosses | 254 | 239 |
| images where any of these counts grew | | 0 |

35 of the 37 moved labels were over table text in Go's recorded diagrams as well (same
position in 12.1.2 and 16.1.0, typically `logs->users` across the `user_id` row border and
long foreign keys across the next table); the other 2 are the ADR-012 regressions. The 156
left are long `FOREIGN KEY ...` labels without a free spot beside their port; Go's diagrams
have the same overlaps. All 37 moves were inspected as before/after crops (scratch
`gviz-fix/crops/sheet0*.png`): each label sits next to its port, clear of table text.

The two regressions (label text start, SVG coordinates):

| image | Go 12.1.2 | graphviz-pure / C 16.1.0 | output-gviz-rs |
|---|---|---|---|
| doc-hide-not-related-column `comment_stars.svg` `Additional Relation` | (538.85, -533) below the port | (490.16, -558) on `comment_star_id` | (490.16, -532) below-left of the port, clear of the table and its edge |
| doc-dynamodb `schema.svg` `Thread->Forum` | (203.45, -277.6) on the `ForumName` row border | (161.57, -302.6) on `ForumName [S]` | (245.32, -302.6) right of the port, outside the table |

Visual metrics against Go's SVG (review harness `visual`, aligned): `comment_stars.svg`
0.498% / SSIM 0.9905 before, 0.493% / 0.9904 after; `schema.svg` (dynamodb) 0.128% / 0.9972
before, 0.126% / 0.9966 after. In the 35 changed images the SSIM against Go goes down
slightly, because the labels leave Go's (overlapping) positions (all 306, aligned with
`xml:space`: median SSIM 0.9965 before and after, minimum 0.9845 to 0.9597, max differing
pixels 0.77% to 1.42%); the overlap counts above are the readability measure. Side by side (Go 12.1.2 | graphviz-pure = C 16.1.0 | output-gviz-rs):
[7-label-fix-comment_stars-12-16-fixed.png](graphviz-pure-review/7-label-fix-comment_stars-12-16-fixed.png),
[8-label-fix-dynamodb-schema-12-16-fixed.png](graphviz-pure-review/8-label-fix-dynamodb-schema-12-16-fixed.png).

### PNG/JPG fonts and size: fix

(The `er.font` and bold-name parts of this section are superseded by ADR-014: see
"er.font measured layout" below.)

- Drawing: `GraphJobs::render_raster_svg_as` (Graphviz's cairo-job SVG) rasterized with
  resvg 0.48.1 and a fontdb holding only the crate's faces: Arimo 1.341 Regular for `Arial`
  (as graphviz-pure-raster) and Arimo Bold for `Arial Bold` (Pango's reading of that name:
  family Arial, bold). Static instances of Arimo[wght] from graphviz-pure-raster 1.2.0,
  subset to Latin/Greek/Cyrillic and unhinted: 2 x 146 KB, SIL OFL 1.1 (license and
  provenance in `output-gviz-rs/fonts/`).
- Graphviz measures `Arial Bold` with Times' metrics (no table of that name; C does the
  same without Pango), and Arimo Bold is wider: a name whose drawn width exceeds its room
  (up to 4 pt before the `[TYPE]` after it) is condensed with `textLength`. 2 names per PNG
  case (`long_long_..._table_name` in its own image and in `schema.png`).
- `er.font`: resolved as Go's `getFaceFunc` (a file, else `ffff.FuzzyFindPath` over the
  `fontdir` directories with `sahilm/fuzzy`), with Go's errors (`could not find font: ...`,
  `freetype: invalid TrueType format: ...`), also for SVG as in Go. The face is added to the
  fontdb after Arimo and draws every character the bundled faces lack (Japanese in comments
  and table names). Latin text keeps Arimo: drawn with M+ 1p it overran its cells (the
  layout measured Arial), which the first trial showed (`[text]Comment ...` over the cell
  edge).
- Size: Graphviz's raster size is the page (drawing + `pad`) at 96 dpi rounded from the
  unrounded page; graphviz-pure-raster derives it from the SVG's rounded `width`/`height`.
  output-gviz-rs uses the unrounded page: **22/22 PNG have go-graphviz's dimensions**
  (graphviz-pure-raster: 8/22, the others off by one pixel).

| PNG metric | graphviz-pure-raster 1.2.0 | output-gviz-rs |
|---|---:|---:|
| `doc-font`: characters without a glyph (tofu) | 28 | 0 |
| table names drawn in a serif face (`doc-png` 40, `doc-font` 32) | 72 | 0 (bold sans) |
| table names condensed to fit | | 4 |
| PNG size equal to go-graphviz's | 8/22 | 22/22 |

Checked by eye: `doc-font` `posts.png`, `users.png`, `schema.png` (Japanese `エントリ`, `本文`
in M+ 1p, bold sans names, Latin text inside its cells) and `doc-png` `schema.png`,
`long_long_..._table_name.png`, `comment_stars.png`, `users.png`. Side by side (recorded
go-graphviz | graphviz-pure-raster | output-gviz-rs):
[9-font-fix-doc-font-posts.png](graphviz-pure-review/9-font-fix-doc-font-posts.png),
[10-font-fix-doc-png-long-table-name.png](graphviz-pure-review/10-font-fix-doc-png-long-table-name.png).

### Proof and rerun

- Go probe `probes/output-gviz-rs` (outside the repo; sources in
  `output-gviz-rs/tests/fixtures/generator/`): the review probe plus the analyzed schema
  (before `ModifySchema`) per case; go-graphviz's render of every DOT equals the recorded
  fixture, 306/306. Its error probe runs Go's real `gviz.Output` in 12 scenarios.
- `cargo test` in `rust/output-gviz-rs`: DOT equals Go's for 306/306 images (config-rs +
  schema-rs + output-rs), file paths equal Go's, SVG equals graphviz-pure's render except
  the moved labels, the label counts above, PNG sizes 22/22, and `output` equals Go in the
  12 scenarios (stdout, error text, files left).
- Visual rerun: render every DOT with `cargo run --release --example render` into a copy of
  the manifest's dirs (`.rs.svg`, `.rs.png`), then the review harness `visual` mode.

## er.font measured layout (2026-12-10, ADR-014)

The user's decision (ADR-014): with `er.font`, every text of a PNG/JPG is drawn with that
font, as Go does, and the layout measures text with it so text fits its cells. Done in
pure Rust; SVG output unchanged.

### Design

- **Hook in graphviz-pure.** graphviz-pure 1.2.0 sizes every text span with Graphviz's
  built-in metric tables (`graphviz-pure-core` `font::estimate_text_size_styled`, C's
  `estimate_textspan_size`), the only path all sizes go through (table cells and other
  HTML spans in `graphviz-pure-geom`, plain node/edge/head/tail/x labels through
  `make_simple_label`, xdot text). `graphviz-pure-core` 1.2.0 is vendored in
  `rust/vendor/graphviz-pure-core-1.2.0` with one patch (`rust/vendor/PATCHES.md`): a trait
  `font::TextMeasurer` and `font::with_text_measurer(Rc<dyn TextMeasurer>, f)`, a scoped
  thread-local that gives the width when set and falls back to the tables otherwise (the
  height stays `1.2 * size`, which the HTML-label code needs). No measurer, no change:
  the 284 recorded SVG diagrams are byte identical to the pre-patch output. Wired with
  `[patch.crates-io]` in `rust/output-gviz-rs`, `rust/cmd-rs` and `rust/app` (cargo reads
  `[patch]` only from the root manifest of a build).
- **Measurer** (`output-gviz-rs` `measure.rs`): lays each span out with usvg exactly as resvg
  will draw it: a `<text>` with the attributes Graphviz's SVG renderer writes for that font,
  size (two decimals) and `<B>`/`<I>` flags, the content escaped the same way (a space after
  a space becomes U+00A0), restyled for bold like the drawing, with the same fontdb,
  font fallback and harfrust shaping (kerning on). The width is the sum of the advances
  (usvg's text bounding box). Spans of only spaces (usvg drops them) are measured as the
  difference after a digit without kerning. Cached per span. No crate was added: usvg is
  already resvg's.
- **Where it is installed:** around parse, layout, label fix and rendering of a raster
  image (graphviz-pure lays HTML labels out again when it renders; the label fix measures
  labels again). The SVG path installs nothing.
- **Fonts** (`fonts.rs`): with `er.font`, the font is registered for `Arial`, `Arial Bold`,
  `Helvetica`, `Times`, `Times-Roman`, `Times New Roman` and the generic families (also
  usvg's serif fallback), and bundled Arimo Regular/Bold only under their own name, as
  per-glyph fallback (usvg takes the first face that has the character). Bold text
  (`Arial Bold`, `font-weight` bold): the font's own face if it is bold (weight >= 600),
  its `wght` axis if it is variable (`font-weight="bold"` is added, usvg maps it to
  `wght` 700), else a **synthetic bold like FreeType's/cairo's**: stroke in the text colour
  of 1/24 em and `letter-spacing` 1/24 em (usvg adds it after every cluster but the last).
  Chosen over regular so table names stay distinguishable, as in the default rendering.
  The measurer goes through the same restyling, so bold is measured as drawn.
- **Default path (no `er.font`) changed deliberately:** it is measured with Arimo too. The
  `Arial Bold` names had been measured with Times' metrics (no table of that name) and were
  condensed with `textLength` when they overran (`fit.rs`); `fit.rs` is removed. `Arial` is
  now Arimo with kerning instead of Arial's table without, so widths shift by fractions of a
  point. `Arimo Bold` is also registered for `Arial`/`Helvetica`/`Times` at weight 700, so
  an HTML `<B>` would be drawn bold (tbls does not emit one).
- **Line height** (ascent/descent): kept at Graphviz's 1.2 em (changing it needs a patch of
  graphviz-pure-geom's HTML layout too). Checked instead: the ink of every drawn text stays
  inside its cell vertically for every recorded PNG and every font tried (below). The only
  near-contacts are the 18 pt bold name and the 14 pt table comment under it in a header
  cell: with fonts that have deep descenders (M+ 1p, Inter) the ink boxes of `p` in
  `user_options` and the comment line below overlap by under 0.5 pt without the glyphs
  touching (checked by eye); Graphviz places those two lines, as it did in Go.

### Results

Images (recorded go-graphviz | ADR-013 output | ADR-014 output where relevant):

| PNG case | images | change |
|---|---:|---|
| `doc-font` (M+ 1p Light) | 11 | all text in M+ 1p, table names synthetic bold; widths follow M+ (schema 3248 -> 3421 px wide), heights unchanged |
| `doc-png` (default) | 11 | measured with Arimo: no condensed names, widths -3..+82 px (schema 2548 -> 2630), heights unchanged |
| SVG (all cases) | 284 | none (byte identical, with and without `er.font`) |

Text fit (output-gviz-rs `textfit::check`: each drawn text's advance box horizontally and
ink box vertically against its table cell, or its head/tail label box; plus texts on one
cell line not overlapping), all 22 recorded PNG diagrams (`doc-font` and `doc-png` DOTs):

| font | texts | out of their box | worst | edge labels over table text (raster layout vs SVG layout) |
|---|---:|---:|---:|---|
| recorded settings (M+ for doc-font, Arimo for doc-png) | 1078 | 0 | 0.000 pt | 16 vs 16, crossed 21 vs 21 |
| M+ 1p Light for all | 1078 | 0 | 0.000 pt | 16 vs 16 |
| IPAGothic (wide, CJK) | 1078 | 0 | 0.000 pt | 16 vs 16 |
| Carlito (narrow, no CJK: Japanese is tofu, as in Go with that font) | 1078 | 0 | 0.000 pt | 16 vs 16 |
| Arimo[wght] (variable: real bold) | 1078 | 0 | 0.000 pt | 16 vs 16 |
| Inter Bold (.otf, bold face) | 1078 | 0 | 0.000 pt | 16 vs 16, crossed 22 vs 21 |
| DejaVu Sans Mono (very wide) | 1078 | 0 | 0.000 pt | 21 vs 16 (wider tables leave the label placer fewer free spots; cosmetic) |

Before (ADR-013 output with M+): `doc-font` Latin text in Arimo, so `er.font` did not
draw it; drawn in M+ with the old layout, text overran its cells (first trial of ADR-013).
The PNGs `tbls doc` writes through `rust/app` equal the crate's renders byte for byte
(checked on `doc-font` and `doc-png` against the compose MySQL).

Checked by eye: `doc-font` `posts.png`, `schema.png`, `user_options.png` (header crop),
`doc-png` `schema.png`, `long_long_..._table_name.png`, and `posts.png` in IPAGothic,
Carlito, Arimo[wght], DejaVu Sans Mono: no text runs out of its cell or into the next
text, Japanese is drawn in M+/IPAGothic, every Latin text is in the selected font. Side by
side:
[11-erfont-measured-doc-font-posts.png](graphviz-pure-review/11-erfont-measured-doc-font-posts.png)
(ADR-013 | ADR-014),
[12-erfont-other-fonts-doc-font-posts.png](graphviz-pure-review/12-erfont-other-fonts-doc-font-posts.png)
(IPAGothic | Carlito | Arimo[wght] | DejaVu Sans Mono),
[13-default-png-measured-long-table-name.png](graphviz-pure-review/13-default-png-measured-long-table-name.png)
(ADR-013 condensed | ADR-014 measured).

Tests (`cargo test` in `rust/output-gviz-rs`): `tests/raster.rs` (every text of the 22
PNG within its box, with the recorded and the other font setting; `er.font` serves every
family; synthetic-bold markup; the 284 SVG equal the pre-patch digests
`tests/fixtures/svg-fnv64.txt`, with and without `er.font`), `tests/svg.rs` (PNG size is
the page at 96 dpi with go-graphviz's height), unit tests of the measurer.

Re-recording: the recorded `doc-font` and `doc-png` cases (22 PNG files) hold the ADR-013
images; they change under ADR-014 and must be re-recorded (only those image files).

### Feature request for graphviz-pure (draft)

> **Title:** Pluggable text measurement (a `gvtextlayout` equivalent) for callers that
> draw with real fonts
>
> graphviz-pure sizes every text span with the built-in metric tables of
> `lib/common/textspan_lut.c` (`estimate_textspan_size`), as C Graphviz does without a
> text-layout plugin. Applications that rasterize the output themselves (we draw the
> cairo-job SVG from `GraphJobs::render_raster_svg_as` with resvg and our own fonts) need
> the layout to measure with those fonts, as C Graphviz does with the Pango plugin:
> otherwise text drawn with a wider font, a font for an unknown face name (measured with
> Times' metrics) or CJK text (each UTF-8 byte measured as a space) overruns its HTML
> table cell.
>
> Request: a public hook that replaces the width (ideally the full `textspan_t` result:
> width, height, `yoffset_layout`, `yoffset_centerline`, like `gvtextlayout_engine_t`)
> for a span given its text, font name, size and flags, used everywhere `textspan_size`
> is used: plain labels (`storeline`), HTML labels both when the layout sizes them and
> when the renderer lays them out again, and xdot text. Without a hook the output must
> stay byte identical. For example a `TextMeasurer` trait object in `LayoutOptions` (and
> in the render job), or a scoped setter.
>
> We carry a minimal patch of `graphviz-pure-core` 1.2.0 that does this for the width
> only: a trait `font::TextMeasurer { fn text_width(&self, text, font_name, font_size,
> bold, italic) -> Option<f64> }` and `font::with_text_measurer(Rc<dyn TextMeasurer>, f)`
> (a thread-local restored on exit), consulted in `estimate_text_size_styled` with the
> tables as the fallback (about 60 lines, diff attached). Height and baseline offsets
> would need `graphviz-pure-geom`'s `html_label.rs` to take them from the measurer instead
> of `size * LINESPACING`, `size` and `0.1 * size` (and its `debug_assert` on the height).
> Happy to send a PR in whichever shape you prefer.

## Result

306 recorded images (284 SVG, 22 PNG; no JPG) in 28 cases.

| Verdict | Images | Meaning |
| --- | ---: | --- |
| EQUIVALENT | 282 | All SVG except two. Same graph, nodes, edges, texts, ports, colours, styles, links; identical node boxes and edge paths; differences are the cosmetic or upgrade-related kinds below |
| REVIEW | 2 SVG | One edge tail label is placed elsewhere (layout of the label, not content) |
| DIFFERENT | 22 PNG | The recorded go-graphviz PNGs are broken renders; graphviz-pure draws the whole diagram, with other fonts (and no custom font) |

REVIEW (SVG):

- `doc-dynamodb.out/out/dynamodb/schema.svg`: tail label `Thread->Forum` of edge
  `Thread:ForumName->Forum:Name` moves from (203.45,-277.6) to (161.57,-302.6) and now sits on
  the `ForumName` row's top border inside the `Thread` node
  ([1-dynamodb-schema-taillabel-moved.png](graphviz-pure-review/1-dynamodb-schema-taillabel-moved.png)).
- `doc-hide-not-related-column.out/out/hide_not_related_column/comment_stars.svg`: tail label
  `Additional Relation` of edge `logs:comment_star_id->comment_stars:id` moves from
  (538.85,-533.0) to (490.16,-558.0), from just below the `logs` node to on top of the
  `comment_star_id` text in it, which makes that row harder to read
  ([2-hide-not-related-column-comment_stars-taillabel-moved.png](graphviz-pure-review/2-hide-not-related-column-comment_stars-taillabel-moved.png)).

DIFFERENT (PNG, all 22 of `doc-png` and `doc-font`):

- The recorded PNGs are already broken renders from go-graphviz v0.2.10, which draws PNG with
  its own Go image backend. The single-table images (`CamelizeTable`, `hyphen-table`, `logs`,
  `long_long_…_table_name`, `post_comments` in both cases) are plain grey boxes with no text and
  no lines: 0.00% near-black pixels. The multi-table images have edge splines filled as large
  black areas, no cell borders, and the focused table (the one with `border="3"`) blank: for
  example `users.png` has 10.38% near-black pixels, against 2.09% in the new one. graphviz-pure
  draws the complete diagram, the same layout as its SVG
  ([4-png-users-old-broken-vs-new.png](graphviz-pure-review/4-png-users-old-broken-vs-new.png)).
  This is a correction, but the content changes, so a person has to accept it.
- graphviz-pure-raster draws table names (`font face="Arial Bold"`) with Tinos, a serif face.
  It has no `Arial Bold` alias, and an unknown family falls back to Tinos, just as the text
  measurement falls back to Times metrics. The rest of the text is Arimo (Arial metrics).
- `doc-font` sets `er.font: ./testdata/mplus-1p-light.ttf`, and graphviz-pure-raster ignores it
  (see "Custom font"). The Japanese comments (`エントリ`, `本文`) in `schema.png`, `posts.png`,
  `comments.png` and `users.png` are drawn as tofu boxes
  ([5-font-posts-png-default-raster-tofu.png](graphviz-pure-review/5-font-posts-png-default-raster-tofu.png)).
  The old PNG did not show them either: `posts.png` is blank in the focused table.
- `doc-font/users.png`: the same kind of tail-label move as the two REVIEW SVGs (`FOREIGN KEY
  (user_id) REFERENCES users (id)`, (847.21,-602.8) to (787.18,-575.8)).
- `doc-font` (er.comment: true): column comments are separate `<text>` elements with a leading
  space (`" comments.id"`). The old SVG has no `xml:space="preserve"`, so renderers drop that
  space and draw `[bigint]comments.id`. 16.1.0 keeps it: `[bigint] comments.id`
  ([3-xml-space-leading-space-shown.png](graphviz-pure-review/3-xml-space-leading-space-shown.png)).
  The coordinates are the same. This is a visible upgrade fix, and in the recorded fixtures it
  only appears in the doc-font PNGs. Any user SVG with `er.comment: true` would show it too.

### Custom font (`er.font`) on the PNG path: not supported by graphviz-pure-raster 1.2.0

- `graphviz_pure_raster::rasterize(svg, format, explicit_dpi)` has no font parameter. Its font
  database is a private static holding the bundled Tinos, Arimo and Cousine, aliased to Graphviz's
  Times, Helvetica, Arial and Courier names (`graphviz-pure-raster-1.2.0/src/lib.rs:52-122,
  196-205`). Every other family, including the custom TTF's and `Arial Bold`, falls back to Tinos.
  No system font is read.
- Text measurement for the layout uses Graphviz's built-in metric tables in both stacks. In
  go-graphviz the font loader only affected drawing: the go-graphviz SVG rendered with tbls' font
  loader installed has the same node boxes as graphviz-pure's built-in metrics (0.0 pt
  difference). So the layout does not depend on the custom font in either stack.
- Pure-Rust workaround, tested here: render the raster SVG with the public
  `graphviz_pure_render::decoded::GraphJobs::render_raster_svg_as` (what the graphviz-pure CLI
  does for `-Tpng`), then draw it with resvg 0.48 (the version graphviz-pure-raster uses) and a
  fontdb loaded from the `er.font` file, with the SVG's families mapped to it. The Japanese text is
  then drawn with M+ 1p. Because the layout uses Arial metrics, the wider M+ glyphs overrun some
  cells (`[text]Comment …` runs into the cell edge). Output:
  `/tmp/claude-0/s/471792556918/scratchpad/gviz-review/images/doc-font__*.png-customfont.png`.
  So tbls can keep `er.font` in pure Rust, but not through `graphviz_pure_raster::rasterize`.
  It needs about 30 lines that rasterize with its own fontdb, or a font option upstream.

## What changes in every SVG (cosmetic or upgrade, counted in EQUIVALENT)

| Kind | Images | Evidence |
| --- | ---: | --- |
| Version banner comment | 306 | ignored (comments are not compared) |
| `xml:space="preserve"` on every `<text>` | 306 | visible only where a text starts with or repeats a space (doc-font, above) |
| `viewBox` rounded to integers | 306 | Δ ≤ 0.5 pt (mean 0.23); `width`/`height` attributes unchanged in all 306 |
| Edge-label baseline 1 pt lower in 12.1.2 | 179 (every edge-label text, 620) | y differs by exactly 1.0, x unchanged |
| Outer `border="3"` of the focused table drawn before the cells instead of after | 268 | same coordinates; the next `stroke="none"` cell polygon carries a stray `stroke-width="3"` that draws nothing |

Node and cluster bounding boxes (shapes) and edge paths: **0.0 pt difference in all 306
images** (990 nodes, 656 edges, 1 cluster, 306 graphs). Text positions inside nodes: 0.0 pt.
The only geometry changes are the 1 pt label baseline and the 3 tail labels (41.9, 48.7 and
60.0 pt).

Visual metrics over the 306 SVG pairs (resvg, same fonts):

| Mode | identical | diff px mean / max | SSIM min / median |
| --- | ---: | --- | --- |
| aligned on the graph origin, 1 unit = 1 pt | 60 | 0.23% / 3.30% | 0.9427 / 0.9965 |
| aligned + old given `xml:space` (layout and drawing only) | 60 | 0.22% / 0.77% | 0.9845 / 0.9965 |
| as a viewer shows them (written width/height, top-left) | 0 | 3.43% / 6.61% | 0.9422 / 0.9810 |

The "as viewed" figures are lower because the old SVGs map a fractional viewBox onto integer
`width`/`height` (for example 938.53 → 939 pt), which scales the old drawing by a fraction of a percent (0.5 pt over the image size) and
moves every anti-aliased edge by a fraction of a pixel. The new viewBox equals the size.
The lowest aligned SSIMs (0.98–0.99, ≤ 0.77% pixels) come from images with many edge labels
(the 1 pt baseline) and the thick border's anti-aliasing. The 3.30% case is doc-font's
`post_comments` and is entirely the `xml:space` leading space.

PNG pairs (decoded pixels, old fixture vs new graphviz-pure-raster PNG, padded to the larger
size, top-left): 17.3–50.2% of pixels differ, SSIM 0.64–0.87. Sizes are equal or ±1 px
(8 of 22 equal in both dimensions). These numbers measure the broken old renders, not a layout
change: the layouts were compared through the SVGs of the same DOT, as above.

## Method

1. **Inventory.** Every `.svg/.png/.jpg/.jpeg` under `rust/app-cases/*.out/`: 306 files in 28
   `doc-*`/`trap-273-doc` cases (table below). No other case records an image:
   - `out -t svg|png -o …` cases: `out-mysql-svg-file`, `out-sqlite-png-file` exit 1 with
     `open out/…: no such file or directory`. `example-013-out`, `example-014-out`,
     `trap-007/008/181/182/243/244-out` and `trap-178-doc` exit 1 with `unsupported driver ''`.
   - No `*.stdout` holds SVG or PNG bytes.
   - `diff-sqlite-er-format` and `trap-226-diff` (`--er-format svg`) write no images.
   - The 232 images under `app-cases/files/sample/` are inputs (the repository's sample docs, for
     the `diff-*` cases), not outputs of a case.
2. **Exact DOT (Go probe).** The Go probe ([probe-main.go.txt](graphviz-pure-review/probe-main.go.txt),
   [probe-go.mod.txt](graphviz-pure-review/probe-go.mod.txt): tbls' go.mod plus
   `replace github.com/k1LoW/tbls => /home/user/tbls`; tbls' go.sum; build tags
   `timetzdata sqlite_fts5 sqlite_json1 minicore_disabled`; the same driver imports as `main.go`)
   copies `cmd/doc.go` RunE: the same pflag definitions, `loadDocArgs`, `config.New`/`Load`,
   `datasource.Analyze`, `ModifySchema`, `NeedToGenerateERImages`. Then, for every file that
   `gviz.Output` writes (schema, each table, each viewpoint; `gviz.Output` changes no config), it
   saves `dot.New(c).OutputSchema/OutputTable/OutputViewpoint` and renders it with a copy of
   `gviz.render`: a new `graphviz.New` per image, `SetFontLoader` with `getFaceFunc` when
   `er.font` is set, `ParseBytes`, `Render(c.ER.Format)`. For PNG cases it also renders the same
   DOT as SVG. [run_probe.py.txt](graphviz-pure-review/run_probe.py.txt) runs it for each case
   from a fresh copy of `app-cases/files`, against the live compose databases, with the case's
   args and `env.add` (TBLS_DSN/TBLS_DOC_PATH, AWS_* for dynamodb).
   **Check: the go-graphviz render equals the recorded fixture byte for byte for 306/306 images,
   PNG included.** So the DOT is exactly what tbls fed Graphviz.
3. **New renders (pure Rust).** The harness ([harness-main.rs.txt](graphviz-pure-review/harness-main.rs.txt),
   [harness-Cargo.toml.txt](graphviz-pure-review/harness-Cargo.toml.txt)) uses graphviz-pure
   1.2.0 crates, graphviz-pure-raster 1.2.0, resvg 0.48.1 and png 0.18, with no C or FFI crates.
   SVG comes from `graphviz_pure::render_dot(dot, "dot", "svg")`. PNG follows the graphviz-pure
   CLI's `-Tpng` path: `GraphJobs::render_raster_svg_as(0, "png")` then
   `graphviz_pure_raster::rasterize`. The raster SVG has the same groups, texts, shapes and
   geometry as the plain SVG; only colour spellings differ (`#000000` vs `black`), checked on
   all 22.
4. **Semantic comparison** ([semantic.py.txt](graphviz-pure-review/semantic.py.txt)). Both SVGs
   are parsed. Graph, cluster, node and edge groups are keyed by class + `<title>` + occurrence.
   Per group it compares: text contents in order with font family, size, weight, style, fill
   and anchor; the multiset of shapes (tag, fill, stroke, dasharray and stroke-width when
   stroked, opacities); element counts per tag (arrowhead polygons and ellipses, table cell
   polygons); links (`xlink:href`, `xlink:title`, target); ids; and the svg root attributes
   except size. The old SVG is the fixture, or for PNG cases go-graphviz's SVG of the same DOT.
   Geometry is quantified separately: node and cluster shape bounding boxes, edge path points,
   edge-label text positions, text positions inside nodes, viewBox.
   **Result: 0 semantic differences in 306/306.**
5. **Visual comparison** (harness `visual`). Both SVGs are drawn by the same resvg with the
   same font database: graphviz-pure-raster's bundled Arimo, Tinos and Cousine files, aliased to
   Arial, Arial Bold, Helvetica, Times and Courier, plus M+ 1p for CJK. Each is drawn at 96 dpi
   on white, with width/height set to its viewBox and both aligned on the graph origin
   (`translate` of `graph0`). The metrics are % differing pixels (any channel, and channel
   delta > 32), max and mean channel delta, and mean SSIM on luma (8×8 windows, stride 4). The
   same is repeated with `xml:space="preserve"` added to the old SVG, and once more "as viewed".
   PNG fixtures are compared as decoded pixels.
   [png_ink.py.txt](graphviz-pure-review/png_ink.py.txt) counts near-black pixels.
   [report.py.txt](graphviz-pure-review/report.py.txt) applies the verdict rules. Side-by-side
   images (old | new | diff, red = changed pixel) for all 306 are in
   `/tmp/claude-0/s/471792556918/scratchpad/gviz-review/images/`. Six are copied to
   [graphviz-pure-review/](graphviz-pure-review/), including
   [6-sqlite-posts-typical-equivalent.png](graphviz-pure-review/6-sqlite-posts-typical-equivalent.png),
   a typical EQUIVALENT image (only the 1 pt label baseline and the border anti-aliasing).

Verdict rules: DIFFERENT for any semantic difference or a visible content change (all PNGs).
REVIEW for any node, cluster or edge-path movement, or an edge label moved by more than 1.5 pt.
EQUIVALENT otherwise.

Not verified: whether the three tail-label moves are Graphviz 16.1.0 behaviour (xlabel placement
changed between 12 and 16) or a port difference. C Graphviz 16.1.0 is not available here. The
graphviz-pure README claims byte identity with C 16.1.0 on its corpora.

### Rerun

```sh
# Go probe (outside the repo); put tbls' go.sum next to go.mod
cp probe-main.go.txt $P/main.go; cp probe-go.mod.txt $P/go.mod; cp /home/user/tbls/go.sum $P/
(cd $P && GOFLAGS=-mod=mod go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .)
python3 -I run_probe.py $R $P/probe                    # writes $R/manifest.json, $R/dots/, $R/work/
# Rust harness: Cargo.toml + src/main.rs from the .txt copies
cargo build --release && H=target/release/gviz-review
$H render $R/manifest.json
python3 -I semantic.py $R
$H visual $R/manifest.json $R/images $R/visual.json <graphviz-pure-raster-1.2.0>/fonts rust/app-cases/files/testdata/mplus-1p-light.ttf
python3 -I png_ink.py <the 22 fixture PNGs and their .rs.png> > $R/png_ink.json
python3 -I report.py $R                                # verdicts.json, tables.md
```

## Per-case results

Columns: groups = nodes/edges/clusters. canvas Δ = new − old viewBox (pt). node Δ and edge
path Δ = max coordinate difference (pt). Edge labels = labels whose position changed / all
edge-label texts (max Δ pt). "xml:space visible" = the aligned pixels change when the old SVG
gets `xml:space`. diff px % = pixels that differ in any channel. SVG metrics for PNG cases
compare go-graphviz's and graphviz-pure's SVG of the same DOT.

#### doc-adjust

`tbls doc pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable -c testdata/test_tbls_postgres.yml -j -f out/adjust`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 16/15/0 | +0.38, -0.20 | 0 | 0 | 15/15 (1.00) | no | 0.303 / 0.9942 | 0.303 / 0.9942 | 0.9848 |
| public.users.svg | **EQUIVALENT** | 7/6/0 | -0.06, -0.20 | 0 | 0 | 6/6 (1.00) | no | 0.409 / 0.9933 | 0.409 / 0.9933 | 0.9829 |
| public.user_options.svg | **EQUIVALENT** | 2/1/0 | -0.14, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.356 / 0.9935 | 0.356 / 0.9935 | 0.9874 |
| public.posts.svg | **EQUIVALENT** | 4/3/0 | +0.33, +0.20 | 0 | 0 | 3/3 (1.00) | no | 0.302 / 0.9939 | 0.302 / 0.9939 | 0.9841 |
| public.comments.svg | **EQUIVALENT** | 5/4/0 | +0.18, +0.40 | 0 | 0 | 4/4 (1.00) | no | 0.439 / 0.9916 | 0.439 / 0.9916 | 0.9746 |
| public.comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.06, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.313 / 0.9938 | 0.313 / 0.9938 | 0.9914 |
| public.logs.svg | **EQUIVALENT** | 5/4/0 | +0.28, +0.00 | 0 | 0 | 4/4 (1.00) | no | 0.122 / 0.9978 | 0.122 / 0.9978 | 0.9937 |
| public.post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.08, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.022 / 1.0000 | 0.022 / 1.0000 | 0.9727 |
| public.post_comment_stars.svg | **EQUIVALENT** | 1/0/0 | -0.34, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9931 |
| public.CamelizeTable.svg | **EQUIVALENT** | 2/1/0 | -0.27, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.570 / 0.9878 | 0.570 / 0.9878 | 0.9793 |
| public.hyphen-table.svg | **EQUIVALENT** | 2/1/0 | -0.27, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.512 / 0.9877 | 0.512 / 0.9877 | 0.9800 |
| administrator.blogs.svg | **EQUIVALENT** | 2/1/0 | -0.13, +0.40 | 0 | 0 | 1/1 (1.00) | no | 0.322 / 0.9940 | 0.322 / 0.9940 | 0.9814 |
| backup.blogs.svg | **EQUIVALENT** | 2/1/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.422 / 0.9933 | 0.422 / 0.9933 | 0.9842 |
| backup.blog_options.svg | **EQUIVALENT** | 2/1/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.373 / 0.9934 | 0.373 / 0.9934 | 0.9840 |
| time.bar.svg | **EQUIVALENT** | 2/1/0 | -0.27, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.505 / 0.9923 | 0.505 / 0.9923 | 0.9838 |
| time.hyphenated-table.svg | **EQUIVALENT** | 2/1/0 | +0.27, -0.08 | 0 | 0 | 1/1 (1.00) | no | 0.655 / 0.9912 | 0.655 / 0.9912 | 0.9838 |
| time.referencing.svg | **EQUIVALENT** | 3/2/0 | -0.04, -0.20 | 0 | 0 | 2/2 (1.00) | no | 0.661 / 0.9861 | 0.661 / 0.9861 | 0.9786 |
| viewpoint-0.svg | **EQUIVALENT** | 3/0/0 | -0.21, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.002 / 1.0000 | 0.002 / 1.0000 | 0.9522 |
| viewpoint-1.svg | **EQUIVALENT** | 1/0/0 | -0.37, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9701 |

#### doc-azuresql

`tbls doc ms://SA:MSSQLServer-Passw0rd@localhost:11433/azuresqldb?TrustServerCertificate=true -c testdata/test_tbls_azuresql.yml -f out/azuresql`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 6/4/0 | -0.30, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.001 / 1.0000 | 0.001 / 1.0000 | 0.9823 |
| users.svg | **EQUIVALENT** | 3/2/0 | +0.31, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.007 / 1.0000 | 0.007 / 1.0000 | 0.9850 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.45, -0.20 | 0 | 0 | 0/0 (0.00) | no | 0.001 / 1.0000 | 0.001 / 1.0000 | 0.9754 |
| products.svg | **EQUIVALENT** | 2/1/0 | +0.47, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9721 |
| orders.svg | **EQUIVALENT** | 3/2/0 | +0.11, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9803 |
| order_items.svg | **EQUIVALENT** | 3/2/0 | +0.32, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.009 / 1.0000 | 0.009 / 1.0000 | 0.9700 |
| order_summary.svg | **EQUIVALENT** | 1/0/0 | -0.04, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9995 |

#### doc-clickhouse

`tbls doc clickhouse://default@localhost:9000/testdb -f out/clickhouse`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 7/0/0 | +0.14, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9469 |
| id_value_dictionary.svg | **EQUIVALENT** | 1/0/0 | -0.49, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9609 |
| materialized_view.svg | **EQUIVALENT** | 1/0/0 | -0.05, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9698 |
| numbers_table.svg | **EQUIVALENT** | 1/0/0 | +0.27, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9903 |
| source_table.svg | **EQUIVALENT** | 1/0/0 | +0.28, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9705 |
| t1.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9947 |
| table_name.svg | **EQUIVALENT** | 1/0/0 | -0.22, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.001 / 1.0000 | 0.001 / 1.0000 | 0.9517 |
| view.svg | **EQUIVALENT** | 1/0/0 | -0.22, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9962 |

#### doc-detect-relations

`tbls doc my://root:mypass@localhost:33308/relations -c testdata/test_tbls_detect_relations.yml -f out/detect_relations`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 11/10/0 | +0.05, +0.20 | 0 | 0 | 10/10 (1.00) | no | 0.216 / 0.9961 | 0.216 / 0.9961 | 0.9921 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 |
| comment_stars.svg | **EQUIVALENT** | 3/2/0 | -0.16, -0.20 | 0 | 0 | 2/2 (1.00) | no | 0.183 / 0.9967 | 0.183 / 0.9967 | 0.9809 |
| comments.svg | **EQUIVALENT** | 4/3/0 | +0.28, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.168 / 0.9970 | 0.168 / 0.9970 | 0.9918 |
| external_refs.svg | **EQUIVALENT** | 2/1/0 | +0.19, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.769 / 0.9845 | 0.769 / 0.9845 | 0.9800 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.159 / 0.9971 | 0.159 / 0.9971 | 0.9855 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 |
| posts.svg | **EQUIVALENT** | 4/3/0 | +0.11, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.179 / 0.9967 | 0.179 / 0.9967 | 0.9953 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 6/5/0 | -0.22, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.221 / 0.9962 | 0.221 / 0.9962 | 0.9740 |

#### doc-detect-relations-singular

`tbls doc my://root:mypass@localhost:33308/relations_singular -c testdata/test_tbls_detect_relations_singular.yml -f out/detect_relations_singular`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 9/9/0 | +0.07, +0.20 | 0 | 0 | 9/9 (1.00) | no | 0.219 / 0.9960 | 0.219 / 0.9960 | 0.9909 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 |
| comment.svg | **EQUIVALENT** | 4/3/0 | -0.22, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.168 / 0.9969 | 0.168 / 0.9969 | 0.9868 |
| comment_star.svg | **EQUIVALENT** | 3/2/0 | -0.15, -0.20 | 0 | 0 | 2/2 (1.00) | no | 0.188 / 0.9966 | 0.188 / 0.9966 | 0.9797 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| log.svg | **EQUIVALENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.159 / 0.9971 | 0.159 / 0.9971 | 0.9863 |
| post.svg | **EQUIVALENT** | 4/3/0 | -0.39, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.183 / 0.9967 | 0.183 / 0.9967 | 0.9705 |
| post_comment.svg | **EQUIVALENT** | 1/0/0 | -0.06, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9754 |
| user.svg | **EQUIVALENT** | 6/5/0 | +0.28, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.220 / 0.9965 | 0.220 / 0.9965 | 0.9761 |
| user_option.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.306 / 0.9944 | 0.306 / 0.9944 | 0.9922 |

#### doc-dict

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/dict_test_tbls.yml -f out/dict`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 10/6/0 | +0.42, +0.40 | 0 | 0 | 6/6 (1.00) | no | 0.202 / 0.9962 | 0.202 / 0.9962 | 0.9882 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 |
| comment_stars.svg | **EQUIVALENT** | 3/2/0 | -0.12, -0.40 | 0 | 0 | 2/2 (1.00) | no | 0.440 / 0.9900 | 0.440 / 0.9900 | 0.9712 |
| comments.svg | **EQUIVALENT** | 4/3/0 | +0.16, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.388 / 0.9911 | 0.388 / 0.9911 | 0.9894 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| logs.svg | **EQUIVALENT** | 1/0/0 | +0.10, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9759 |
| long_long_long_long_long_long_long_long_table_name.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 |
| posts.svg | **EQUIVALENT** | 3/2/0 | +0.49, +0.00 | 0 | 0 | 2/2 (1.00) | no | 0.349 / 0.9929 | 0.349 / 0.9929 | 0.9825 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 5/4/0 | -0.37, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.433 / 0.9931 | 0.433 / 0.9931 | 0.9734 |

#### doc-dynamodb

`tbls doc dynamodb://ap-northeast-1 -c testdata/test_tbls_dynamodb.yml -f out/dynamodb` (env AWS_ACCESS_KEY_ID=dummy AWS_DEFAULT_REGION=ap-northeast-1 AWS_ENDPOINT_URL=http://localhost:18000 AWS_SECRET_ACCESS_KEY=dummy)

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **REVIEW** | 4/1/0 | +0.47, -0.20 | 0 | 0 | 1/1 (41.88) | no | 0.128 / 0.9972 | 0.128 / 0.9972 | 0.9811 |
| Forum.svg | **EQUIVALENT** | 2/1/0 | +0.42, -0.40 | 0 | 0 | 1/1 (1.00) | no | 0.229 / 0.9959 | 0.229 / 0.9959 | 0.9629 |
| ProductCatalog.svg | **EQUIVALENT** | 1/0/0 | +0.47, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9868 |
| Reply.svg | **EQUIVALENT** | 1/0/0 | +0.45, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.041 / 1.0000 | 0.041 / 1.0000 | 0.9644 |
| Thread.svg | **EQUIVALENT** | 2/1/0 | -0.07, -0.40 | 0 | 0 | 1/1 (1.00) | no | 0.207 / 0.9960 | 0.207 / 0.9960 | 0.9724 |

#### doc-env-mysql56

`tbls doc -c testdata/test_tbls.yml -f` (env TBLS_DOC_PATH=out/env_mysql56 TBLS_DSN=my://root:mypass@localhost:33306/testdb)

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 9/10/0 | +0.05, +0.40 | 0 | 0 | 10/10 (1.00) | no | 0.367 / 0.9929 | 0.367 / 0.9929 | 0.9851 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9698 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.12, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.337 / 0.9932 | 0.337 / 0.9932 | 0.9867 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.38, +0.00 | 0 | 0 | 4/4 (1.00) | no | 0.473 / 0.9908 | 0.473 / 0.9908 | 0.9768 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9678 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.146 / 0.9973 | 0.146 / 0.9973 | 0.9855 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9748 |
| posts.svg | **EQUIVALENT** | 4/3/0 | -0.17, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.321 / 0.9934 | 0.321 / 0.9934 | 0.9868 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 6/5/0 | +0.16, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.382 / 0.9934 | 0.382 / 0.9934 | 0.9719 |

#### doc-exclude

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/exclude_test_tbls.yml -f out/exclude`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 8/6/0 | +0.42, +0.40 | 0 | 0 | 6/6 (1.00) | no | 0.229 / 0.9955 | 0.229 / 0.9955 | 0.9873 |
| comment_stars.svg | **EQUIVALENT** | 3/2/0 | -0.12, -0.40 | 0 | 0 | 2/2 (1.00) | no | 0.440 / 0.9900 | 0.440 / 0.9900 | 0.9712 |
| comments.svg | **EQUIVALENT** | 4/3/0 | +0.16, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.388 / 0.9911 | 0.388 / 0.9911 | 0.9894 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| long_long_long_long_long_long_long_long_table_name.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 |
| posts.svg | **EQUIVALENT** | 3/2/0 | +0.49, +0.00 | 0 | 0 | 2/2 (1.00) | no | 0.349 / 0.9929 | 0.349 / 0.9929 | 0.9825 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 5/4/0 | -0.37, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.433 / 0.9931 | 0.433 / 0.9931 | 0.9734 |

#### doc-font

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/font_test_tbls.yml -f out/font`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM | PNG old→new size, diff px %, SSIM |
|---|---|---|---|---|---|---|---|---|---|---|---|
| schema.png | **DIFFERENT** | 10/6/0 | +0.08, -0.20 | 0 | 0 | 6/6 (1.00) | yes | 0.422 / 0.9924 | 0.182 / 0.9966 | 0.9873 | 3248x2026→3248x2025, 17.3, 0.872 |
| CamelizeTable.png | **DIFFERENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 | 464x263→464x264, 27.5, 0.754 |
| comment_stars.png | **DIFFERENT** | 3/2/0 | -0.12, +0.20 | 0 | 0 | 2/2 (1.00) | yes | 0.711 / 0.9851 | 0.412 / 0.9907 | 0.9770 | 1333x996→1333x996, 28.5, 0.803 |
| comments.png | **DIFFERENT** | 4/3/0 | -0.47, +0.20 | 0 | 0 | 3/3 (1.00) | yes | 0.607 / 0.9884 | 0.325 / 0.9934 | 0.9750 | 1387x1508→1387x1508, 28.7, 0.799 |
| hyphen-table.png | **DIFFERENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 | 444x305→444x304, 33.0, 0.734 |
| logs.png | **DIFFERENT** | 1/0/0 | +0.10, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9979 | 359x483→359x483, 41.2, 0.690 |
| long_long_long_long_long_long_long_long_table_name.png | **DIFFERENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 | 866x263→867x264, 32.2, 0.750 |
| post_comments.png | **DIFFERENT** | 1/0/0 | +0.03, +0.00 | 0 | 0 | 0/0 (0.00) | yes | 3.298 / 0.9427 | 0.001 / 1.0000 | 0.9422 | 617x483→617x483, 50.2, 0.641 |
| posts.png | **DIFFERENT** | 3/2/0 | +0.21, -0.20 | 0 | 0 | 2/2 (1.00) | yes | 0.701 / 0.9859 | 0.264 / 0.9941 | 0.9743 | 900x1522→900x1521, 32.8, 0.788 |
| user_options.png | **DIFFERENT** | 2/1/0 | -0.42, +0.20 | 0 | 0 | 1/1 (1.00) | yes | 0.549 / 0.9885 | 0.286 / 0.9935 | 0.9706 | 737x830→736x831, 29.2, 0.783 |
| users.png | **DIFFERENT** | 5/4/0 | -0.37, -0.20 | 0 | 0 | 4/4 (60.03) | yes | 0.677 / 0.9864 | 0.403 / 0.9916 | 0.9745 | 2142x1010→2141x1009, 32.7, 0.761 |

#### doc-hide

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/hide_test_tbls.yml -f out/hide`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 10/6/0 | +0.42, +0.40 | 0 | 0 | 6/6 (1.00) | no | 0.202 / 0.9962 | 0.202 / 0.9962 | 0.9882 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 |
| comment_stars.svg | **EQUIVALENT** | 3/2/0 | -0.12, -0.40 | 0 | 0 | 2/2 (1.00) | no | 0.440 / 0.9900 | 0.440 / 0.9900 | 0.9712 |
| comments.svg | **EQUIVALENT** | 4/3/0 | +0.16, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.388 / 0.9911 | 0.388 / 0.9911 | 0.9894 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| logs.svg | **EQUIVALENT** | 1/0/0 | +0.10, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9759 |
| long_long_long_long_long_long_long_long_table_name.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 |
| posts.svg | **EQUIVALENT** | 3/2/0 | +0.49, +0.00 | 0 | 0 | 2/2 (1.00) | no | 0.349 / 0.9929 | 0.349 / 0.9929 | 0.9825 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 5/4/0 | -0.37, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.433 / 0.9931 | 0.433 / 0.9931 | 0.9734 |

#### doc-hide-not-related-column

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls_hide_not_related_column.yml -f out/hide_not_related_column`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 10/10/0 | +0.05, -0.40 | 0 | 0 | 10/10 (1.00) | no | 0.371 / 0.9928 | 0.371 / 0.9928 | 0.9848 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.056 / 1.0000 | 0.056 / 1.0000 | 0.9985 |
| comment_stars.svg | **REVIEW** | 4/3/0 | -0.12, +0.00 | 0 | 0 | 3/3 (48.69) | no | 0.498 / 0.9905 | 0.498 / 0.9905 | 0.9880 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.38, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.703 / 0.9881 | 0.703 / 0.9881 | 0.9767 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.058 / 1.0000 | 0.058 / 1.0000 | 0.9985 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.13, +0.40 | 0 | 0 | 4/4 (1.00) | no | 0.214 / 0.9960 | 0.214 / 0.9960 | 0.9814 |
| long_long_long_long_long_long_long_long_table_name.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9985 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.064 / 1.0000 | 0.064 / 1.0000 | 0.9994 |
| posts.svg | **EQUIVALENT** | 4/3/0 | +0.11, +0.40 | 0 | 0 | 3/3 (1.00) | no | 0.613 / 0.9887 | 0.613 / 0.9887 | 0.9781 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.40, +0.40 | 0 | 0 | 1/1 (1.00) | no | 0.672 / 0.9869 | 0.672 / 0.9869 | 0.9648 |
| users.svg | **EQUIVALENT** | 6/5/0 | -0.38, +0.00 | 0 | 0 | 5/5 (1.00) | no | 0.654 / 0.9880 | 0.654 / 0.9880 | 0.9775 |

#### doc-mariadb

`tbls doc maria://root:mypass@localhost:33309/testdb -c testdata/test_tbls.yml -f out/mariadb`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 10/11/0 | -0.36, -0.40 | 0 | 0 | 11/11 (1.00) | no | 0.334 / 0.9936 | 0.334 / 0.9936 | 0.9802 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9698 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.38, +0.20 | 0 | 0 | 4/4 (1.00) | no | 0.460 / 0.9911 | 0.460 / 0.9911 | 0.9746 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.12, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.327 / 0.9934 | 0.327 / 0.9934 | 0.9895 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9678 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.146 / 0.9973 | 0.146 / 0.9973 | 0.9851 |
| posts.svg | **EQUIVALENT** | 4/3/0 | -0.17, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.320 / 0.9938 | 0.320 / 0.9938 | 0.9856 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9748 |
| same_name_constraints.svg | **EQUIVALENT** | 2/1/0 | +0.42, -0.40 | 0 | 0 | 1/1 (1.00) | no | 0.396 / 0.9926 | 0.396 / 0.9926 | 0.9671 |
| users.svg | **EQUIVALENT** | 7/6/0 | -0.34, -0.40 | 0 | 0 | 6/6 (1.00) | no | 0.374 / 0.9937 | 0.374 / 0.9937 | 0.9673 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |

#### doc-mongo

`tbls doc mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin -f out/mongo`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 1/0/0 | -0.13, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9698 |
| test.restaurants.svg | **EQUIVALENT** | 1/0/0 | -0.13, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9733 |

#### doc-mssql

`tbls doc ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb -c testdata/test_tbls_mssql.yml -f out/mssql`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 14/12/0 | +0.47, +0.20 | 0 | 0 | 4/4 (1.00) | no | 0.035 / 0.9995 | 0.035 / 0.9995 | 0.9930 |
| tableWithOutClusterIndex.svg | **EQUIVALENT** | 1/0/0 | +0.50, -0.20 | 0 | 0 | 0/0 (0.00) | no | 0.002 / 1.0000 | 0.002 / 1.0000 | 0.9665 |
| users.svg | **EQUIVALENT** | 7/6/0 | +0.45, -0.40 | 0 | 0 | 1/1 (1.00) | no | 0.022 / 0.9997 | 0.022 / 0.9997 | 0.9753 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.45, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9877 |
| posts.svg | **EQUIVALENT** | 4/3/0 | +0.45, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.060 / 0.9988 | 0.060 / 0.9988 | 0.9820 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.061 / 0.9990 | 0.061 / 0.9990 | 0.9897 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.061 / 0.9990 | 0.061 / 0.9990 | 0.9904 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.46, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.159 / 0.9970 | 0.159 / 0.9970 | 0.9570 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9756 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | -0.49, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9666 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.48, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9570 |
| administrator.blogs.svg | **EQUIVALENT** | 2/1/0 | -0.03, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.003 / 1.0000 | 0.003 / 1.0000 | 0.9812 |
| name with spaces.svg | **EQUIVALENT** | 1/0/0 | -0.03, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9928 |
| Sales.Product.svg | **EQUIVALENT** | 2/1/0 | -0.48, +0.38 | 0 | 0 | 0/0 (0.00) | no | 0.114 / 1.0000 | 0.114 / 1.0000 | 0.9530 |
| Rabbits.Running.svg | **EQUIVALENT** | 2/1/0 | -0.06, +0.25 | 0 | 0 | 0/0 (0.00) | no | 0.016 / 1.0000 | 0.016 / 1.0000 | 0.9844 |

#### doc-mysql

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -f out/mysql`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 10/10/0 | +0.05, -0.40 | 0 | 0 | 10/10 (1.00) | no | 0.243 / 0.9952 | 0.243 / 0.9952 | 0.9868 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.12, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.326 / 0.9934 | 0.326 / 0.9934 | 0.9894 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.38, +0.20 | 0 | 0 | 4/4 (1.00) | no | 0.464 / 0.9910 | 0.464 / 0.9910 | 0.9750 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.141 / 0.9973 | 0.141 / 0.9973 | 0.9854 |
| long_long_long_long_long_long_long_long_table_name.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 |
| posts.svg | **EQUIVALENT** | 4/3/0 | -0.17, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.323 / 0.9938 | 0.323 / 0.9938 | 0.9859 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 6/5/0 | -0.38, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.384 / 0.9935 | 0.384 / 0.9935 | 0.9683 |

#### doc-mysql56

`tbls doc my://root:mypass@localhost:33306/testdb -c testdata/test_tbls.yml -f out/mysql56`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 9/10/0 | +0.05, +0.40 | 0 | 0 | 10/10 (1.00) | no | 0.367 / 0.9929 | 0.367 / 0.9929 | 0.9851 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9698 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.12, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.337 / 0.9932 | 0.337 / 0.9932 | 0.9867 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.38, +0.00 | 0 | 0 | 4/4 (1.00) | no | 0.473 / 0.9908 | 0.473 / 0.9908 | 0.9768 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9678 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.146 / 0.9973 | 0.146 / 0.9973 | 0.9855 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9748 |
| posts.svg | **EQUIVALENT** | 4/3/0 | -0.17, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.321 / 0.9934 | 0.321 / 0.9934 | 0.9868 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 6/5/0 | +0.16, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.382 / 0.9934 | 0.382 / 0.9934 | 0.9719 |

#### doc-number

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/number_test_tbls.yml -f out/number`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 10/6/0 | +0.42, +0.40 | 0 | 0 | 6/6 (1.00) | no | 0.202 / 0.9962 | 0.202 / 0.9962 | 0.9882 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 |
| comment_stars.svg | **EQUIVALENT** | 3/2/0 | -0.12, -0.40 | 0 | 0 | 2/2 (1.00) | no | 0.440 / 0.9900 | 0.440 / 0.9900 | 0.9712 |
| comments.svg | **EQUIVALENT** | 4/3/0 | +0.16, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.388 / 0.9911 | 0.388 / 0.9911 | 0.9894 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| logs.svg | **EQUIVALENT** | 1/0/0 | +0.10, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9759 |
| long_long_long_long_long_long_long_long_table_name.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 |
| posts.svg | **EQUIVALENT** | 3/2/0 | +0.49, +0.00 | 0 | 0 | 2/2 (1.00) | no | 0.349 / 0.9929 | 0.349 / 0.9929 | 0.9825 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 5/4/0 | -0.37, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.433 / 0.9931 | 0.433 / 0.9931 | 0.9734 |

#### doc-png

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t png -f out/png`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM | PNG old→new size, diff px %, SSIM |
|---|---|---|---|---|---|---|---|---|---|---|---|
| schema.png | **DIFFERENT** | 10/10/0 | +0.05, -0.40 | 0 | 0 | 10/10 (1.00) | no | 0.243 / 0.9952 | 0.243 / 0.9952 | 0.9868 | 2548x2371→2548x2371, 20.4, 0.825 |
| CamelizeTable.png | **DIFFERENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 | 464x263→464x264, 27.5, 0.754 |
| comment_stars.png | **DIFFERENT** | 4/3/0 | -0.12, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.326 / 0.9934 | 0.326 / 0.9934 | 0.9894 | 1333x1424→1333x1424, 19.5, 0.855 |
| comments.png | **DIFFERENT** | 5/4/0 | -0.38, +0.20 | 0 | 0 | 4/4 (1.00) | no | 0.464 / 0.9910 | 0.464 / 0.9910 | 0.9750 | 1122x1465→1121x1465, 29.1, 0.792 |
| hyphen-table.png | **DIFFERENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 | 444x305→444x304, 33.0, 0.734 |
| logs.png | **DIFFERENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.141 / 0.9973 | 0.141 / 0.9973 | 0.9854 | 1738x967→1739x967, 29.5, 0.789 |
| long_long_long_long_long_long_long_long_table_name.png | **DIFFERENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 | 866x263→867x264, 32.2, 0.750 |
| post_comments.png | **DIFFERENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 | 403x469→403x469, 44.6, 0.682 |
| posts.png | **DIFFERENT** | 4/3/0 | -0.17, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.323 / 0.9938 | 0.323 / 0.9938 | 0.9859 | 902x1424→901x1424, 32.3, 0.758 |
| user_options.png | **DIFFERENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 | 701x803→701x803, 24.4, 0.805 |
| users.png | **DIFFERENT** | 6/5/0 | -0.38, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.384 / 0.9935 | 0.384 / 0.9935 | 0.9683 | 2175x926→2175x925, 33.4, 0.738 |

#### doc-postgres

`tbls doc pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable -c testdata/test_tbls_postgres.yml -f out/postgres`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 16/15/0 | +0.38, -0.20 | 0 | 0 | 15/15 (1.00) | no | 0.303 / 0.9942 | 0.303 / 0.9942 | 0.9848 |
| public.users.svg | **EQUIVALENT** | 7/6/0 | -0.06, -0.20 | 0 | 0 | 6/6 (1.00) | no | 0.409 / 0.9933 | 0.409 / 0.9933 | 0.9829 |
| public.user_options.svg | **EQUIVALENT** | 2/1/0 | -0.14, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.356 / 0.9935 | 0.356 / 0.9935 | 0.9874 |
| public.posts.svg | **EQUIVALENT** | 4/3/0 | +0.33, +0.20 | 0 | 0 | 3/3 (1.00) | no | 0.302 / 0.9939 | 0.302 / 0.9939 | 0.9841 |
| public.comments.svg | **EQUIVALENT** | 5/4/0 | +0.18, +0.40 | 0 | 0 | 4/4 (1.00) | no | 0.439 / 0.9916 | 0.439 / 0.9916 | 0.9746 |
| public.comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.06, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.313 / 0.9938 | 0.313 / 0.9938 | 0.9914 |
| public.logs.svg | **EQUIVALENT** | 5/4/0 | +0.28, +0.00 | 0 | 0 | 4/4 (1.00) | no | 0.122 / 0.9978 | 0.122 / 0.9978 | 0.9937 |
| public.post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.08, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.022 / 1.0000 | 0.022 / 1.0000 | 0.9727 |
| public.post_comment_stars.svg | **EQUIVALENT** | 1/0/0 | -0.34, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9931 |
| public.CamelizeTable.svg | **EQUIVALENT** | 2/1/0 | -0.27, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.570 / 0.9878 | 0.570 / 0.9878 | 0.9793 |
| public.hyphen-table.svg | **EQUIVALENT** | 2/1/0 | -0.27, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.512 / 0.9877 | 0.512 / 0.9877 | 0.9800 |
| administrator.blogs.svg | **EQUIVALENT** | 2/1/0 | -0.13, +0.40 | 0 | 0 | 1/1 (1.00) | no | 0.322 / 0.9940 | 0.322 / 0.9940 | 0.9814 |
| backup.blogs.svg | **EQUIVALENT** | 2/1/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.422 / 0.9933 | 0.422 / 0.9933 | 0.9842 |
| backup.blog_options.svg | **EQUIVALENT** | 2/1/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.373 / 0.9934 | 0.373 / 0.9934 | 0.9840 |
| time.bar.svg | **EQUIVALENT** | 2/1/0 | -0.27, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.505 / 0.9923 | 0.505 / 0.9923 | 0.9838 |
| time.hyphenated-table.svg | **EQUIVALENT** | 2/1/0 | +0.27, -0.08 | 0 | 0 | 1/1 (1.00) | no | 0.655 / 0.9912 | 0.655 / 0.9912 | 0.9838 |
| time.referencing.svg | **EQUIVALENT** | 3/2/0 | -0.04, -0.20 | 0 | 0 | 2/2 (1.00) | no | 0.661 / 0.9861 | 0.661 / 0.9861 | 0.9786 |
| viewpoint-0.svg | **EQUIVALENT** | 3/0/0 | -0.21, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.002 / 1.0000 | 0.002 / 1.0000 | 0.9522 |
| viewpoint-1.svg | **EQUIVALENT** | 1/0/0 | -0.37, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9701 |

#### doc-postgres18

`tbls doc pg://postgres:pgpass@localhost:55418/testdb?sslmode=disable -f out/postgres18`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 2/1/0 | +0.20, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.468 / 0.9915 | 0.468 / 0.9915 | 0.9844 |
| public.rooms.svg | **EQUIVALENT** | 2/1/0 | +0.20, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.512 / 0.9916 | 0.512 / 0.9916 | 0.9844 |
| public.reservations.svg | **EQUIVALENT** | 2/1/0 | +0.20, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.460 / 0.9917 | 0.460 / 0.9917 | 0.9847 |

#### doc-postgres95

`tbls doc pg://postgres:pgpass@localhost:55432/testdb?sslmode=disable -c testdata/test_tbls_postgres.yml -f out/postgres95`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 16/15/0 | +0.38, -0.40 | 0 | 0 | 15/15 (1.00) | no | 0.304 / 0.9945 | 0.304 / 0.9945 | 0.9773 |
| public.users.svg | **EQUIVALENT** | 7/6/0 | -0.06, -0.20 | 0 | 0 | 6/6 (1.00) | no | 0.390 / 0.9937 | 0.390 / 0.9937 | 0.9836 |
| public.user_options.svg | **EQUIVALENT** | 2/1/0 | -0.14, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.356 / 0.9935 | 0.356 / 0.9935 | 0.9874 |
| public.posts.svg | **EQUIVALENT** | 4/3/0 | +0.02, +0.20 | 0 | 0 | 3/3 (1.00) | no | 0.310 / 0.9935 | 0.310 / 0.9935 | 0.9885 |
| public.comments.svg | **EQUIVALENT** | 5/4/0 | +0.18, +0.20 | 0 | 0 | 4/4 (1.00) | no | 0.450 / 0.9914 | 0.450 / 0.9914 | 0.9839 |
| public.comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.06, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.322 / 0.9936 | 0.322 / 0.9936 | 0.9865 |
| public.logs.svg | **EQUIVALENT** | 5/4/0 | +0.28, +0.00 | 0 | 0 | 4/4 (1.00) | no | 0.122 / 0.9978 | 0.122 / 0.9978 | 0.9937 |
| public.post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.08, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.022 / 1.0000 | 0.022 / 1.0000 | 0.9727 |
| public.post_comment_stars.svg | **EQUIVALENT** | 1/0/0 | -0.34, +0.00 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9931 |
| public.CamelizeTable.svg | **EQUIVALENT** | 2/1/0 | -0.27, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.570 / 0.9878 | 0.570 / 0.9878 | 0.9793 |
| public.hyphen-table.svg | **EQUIVALENT** | 2/1/0 | -0.27, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.512 / 0.9877 | 0.512 / 0.9877 | 0.9800 |
| administrator.blogs.svg | **EQUIVALENT** | 2/1/0 | -0.13, +0.40 | 0 | 0 | 1/1 (1.00) | no | 0.322 / 0.9940 | 0.322 / 0.9940 | 0.9814 |
| backup.blogs.svg | **EQUIVALENT** | 2/1/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.422 / 0.9933 | 0.422 / 0.9933 | 0.9842 |
| backup.blog_options.svg | **EQUIVALENT** | 2/1/0 | -0.04, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.373 / 0.9934 | 0.373 / 0.9934 | 0.9840 |
| time.bar.svg | **EQUIVALENT** | 2/1/0 | -0.27, -0.20 | 0 | 0 | 1/1 (1.00) | no | 0.505 / 0.9923 | 0.505 / 0.9923 | 0.9838 |
| time.hyphenated-table.svg | **EQUIVALENT** | 2/1/0 | +0.27, -0.08 | 0 | 0 | 1/1 (1.00) | no | 0.655 / 0.9912 | 0.655 / 0.9912 | 0.9838 |
| time.referencing.svg | **EQUIVALENT** | 3/2/0 | -0.04, -0.20 | 0 | 0 | 2/2 (1.00) | no | 0.661 / 0.9861 | 0.661 / 0.9861 | 0.9786 |
| viewpoint-0.svg | **EQUIVALENT** | 3/0/0 | -0.21, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.002 / 1.0000 | 0.002 / 1.0000 | 0.9522 |
| viewpoint-1.svg | **EQUIVALENT** | 1/0/0 | -0.37, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9701 |

#### doc-sqlite

`tbls doc sq://testdata/testdb.sqlite3 -c testdata/test_tbls.yml -f out/sqlite`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 16/10/0 | -0.07, +0.20 | 0 | 0 | 10/10 (1.00) | no | 0.236 / 0.9953 | 0.236 / 0.9953 | 0.9938 |
| users.svg | **EQUIVALENT** | 6/5/0 | -0.07, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.765 / 0.9864 | 0.765 / 0.9864 | 0.9706 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.36, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.466 / 0.9916 | 0.466 / 0.9916 | 0.9879 |
| posts.svg | **EQUIVALENT** | 4/3/0 | +0.33, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.380 / 0.9919 | 0.380 / 0.9919 | 0.9851 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.40, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.527 / 0.9893 | 0.527 / 0.9893 | 0.9812 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.32, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.363 / 0.9927 | 0.363 / 0.9927 | 0.9865 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.21, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.189 / 0.9965 | 0.189 / 0.9965 | 0.9616 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.30, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9706 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.40, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.046 / 1.0000 | 0.046 / 1.0000 | 0.9650 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.38, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9630 |
| check_constraints.svg | **EQUIVALENT** | 1/0/0 | +0.39, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9807 |
| syslog.svg | **EQUIVALENT** | 1/0/0 | +0.10, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9938 |
| access_log.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9934 |
| search_posts.svg | **EQUIVALENT** | 1/0/0 | +0.13, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9731 |
| search_comments.svg | **EQUIVALENT** | 1/0/0 | +0.16, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.045 / 1.0000 | 0.045 / 1.0000 | 0.9922 |
| search_logs.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9929 |
| search_users.svg | **EQUIVALENT** | 1/0/0 | +0.15, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9723 |

#### doc-sqlite-base-url

`tbls doc sq://testdata/testdb.sqlite3 -c testdata/test_tbls.yml -b https://example.com/docs -f out/baseurl`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 16/10/0 | -0.07, +0.20 | 0 | 0 | 10/10 (1.00) | no | 0.236 / 0.9953 | 0.236 / 0.9953 | 0.9938 |
| users.svg | **EQUIVALENT** | 6/5/0 | -0.07, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.765 / 0.9864 | 0.765 / 0.9864 | 0.9706 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.36, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.466 / 0.9916 | 0.466 / 0.9916 | 0.9879 |
| posts.svg | **EQUIVALENT** | 4/3/0 | +0.33, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.380 / 0.9919 | 0.380 / 0.9919 | 0.9851 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.40, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.527 / 0.9893 | 0.527 / 0.9893 | 0.9812 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.32, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.363 / 0.9927 | 0.363 / 0.9927 | 0.9865 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.21, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.189 / 0.9965 | 0.189 / 0.9965 | 0.9616 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.30, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9706 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.40, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.046 / 1.0000 | 0.046 / 1.0000 | 0.9650 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.38, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9630 |
| check_constraints.svg | **EQUIVALENT** | 1/0/0 | +0.39, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9807 |
| syslog.svg | **EQUIVALENT** | 1/0/0 | +0.10, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9938 |
| access_log.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9934 |
| search_posts.svg | **EQUIVALENT** | 1/0/0 | +0.13, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9731 |
| search_comments.svg | **EQUIVALENT** | 1/0/0 | +0.16, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.045 / 1.0000 | 0.045 / 1.0000 | 0.9922 |
| search_logs.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9929 |
| search_users.svg | **EQUIVALENT** | 1/0/0 | +0.15, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9723 |

#### doc-sqlite-dsn-flag

`tbls doc --dsn sq://testdata/testdb.sqlite3 -c testdata/test_tbls.yml --adjust-table --base-url https://example.com -f out/dsnflag`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 16/10/0 | -0.07, +0.20 | 0 | 0 | 10/10 (1.00) | no | 0.236 / 0.9953 | 0.236 / 0.9953 | 0.9938 |
| users.svg | **EQUIVALENT** | 6/5/0 | -0.07, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.765 / 0.9864 | 0.765 / 0.9864 | 0.9706 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.36, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.466 / 0.9916 | 0.466 / 0.9916 | 0.9879 |
| posts.svg | **EQUIVALENT** | 4/3/0 | +0.33, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.380 / 0.9919 | 0.380 / 0.9919 | 0.9851 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.40, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.527 / 0.9893 | 0.527 / 0.9893 | 0.9812 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.32, -0.20 | 0 | 0 | 3/3 (1.00) | no | 0.363 / 0.9927 | 0.363 / 0.9927 | 0.9865 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.21, -0.40 | 0 | 0 | 4/4 (1.00) | no | 0.189 / 0.9965 | 0.189 / 0.9965 | 0.9616 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.30, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9706 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.40, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.046 / 1.0000 | 0.046 / 1.0000 | 0.9650 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.38, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9630 |
| check_constraints.svg | **EQUIVALENT** | 1/0/0 | +0.39, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9807 |
| syslog.svg | **EQUIVALENT** | 1/0/0 | +0.10, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9938 |
| access_log.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9934 |
| search_posts.svg | **EQUIVALENT** | 1/0/0 | +0.13, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9731 |
| search_comments.svg | **EQUIVALENT** | 1/0/0 | +0.16, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.045 / 1.0000 | 0.045 / 1.0000 | 0.9922 |
| search_logs.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9929 |
| search_users.svg | **EQUIVALENT** | 1/0/0 | +0.15, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9723 |

#### doc-sqlite-table-filter

`tbls doc sq://testdata/testdb.sqlite3 -c testdata/test_tbls.yml --table posts -f out/posts_only`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 1/0/0 | -0.01, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.001 / 1.0000 | 0.001 / 1.0000 | 0.9859 |
| posts.svg | **EQUIVALENT** | 1/0/0 | -0.01, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.001 / 1.0000 | 0.001 / 1.0000 | 0.9871 |

#### doc-viewpoints

`tbls doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls_viewpoints.yml -f out/viewpoints`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 10/10/0 | +0.05, -0.40 | 0 | 0 | 10/10 (1.00) | no | 0.243 / 0.9952 | 0.243 / 0.9952 | 0.9868 |
| CamelizeTable.svg | **EQUIVALENT** | 1/0/0 | +0.17, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.038 / 1.0000 | 0.038 / 1.0000 | 0.9701 |
| comment_stars.svg | **EQUIVALENT** | 4/3/0 | -0.12, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.326 / 0.9934 | 0.326 / 0.9934 | 0.9894 |
| comments.svg | **EQUIVALENT** | 5/4/0 | -0.38, +0.20 | 0 | 0 | 4/4 (1.00) | no | 0.464 / 0.9910 | 0.464 / 0.9910 | 0.9750 |
| hyphen-table.svg | **EQUIVALENT** | 1/0/0 | +0.15, -0.40 | 0 | 0 | 0/0 (0.00) | no | 0.035 / 1.0000 | 0.035 / 1.0000 | 0.9681 |
| logs.svg | **EQUIVALENT** | 5/4/0 | +0.13, -0.20 | 0 | 0 | 4/4 (1.00) | no | 0.141 / 0.9973 | 0.141 / 0.9973 | 0.9854 |
| long_long_long_long_long_long_long_long_table_name.svg | **EQUIVALENT** | 1/0/0 | +0.14, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9644 |
| post_comments.svg | **EQUIVALENT** | 1/0/0 | -0.07, +0.40 | 0 | 0 | 0/0 (0.00) | no | 0.025 / 1.0000 | 0.025 / 1.0000 | 0.9750 |
| posts.svg | **EQUIVALENT** | 4/3/0 | -0.17, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.323 / 0.9938 | 0.323 / 0.9938 | 0.9859 |
| user_options.svg | **EQUIVALENT** | 2/1/0 | +0.16, +0.00 | 0 | 0 | 1/1 (1.00) | no | 0.310 / 0.9942 | 0.310 / 0.9942 | 0.9923 |
| users.svg | **EQUIVALENT** | 6/5/0 | -0.38, -0.40 | 0 | 0 | 5/5 (1.00) | no | 0.384 / 0.9935 | 0.384 / 0.9935 | 0.9683 |
| viewpoint-0.svg | **EQUIVALENT** | 4/2/0 | -0.12, +0.20 | 0 | 0 | 2/2 (1.00) | no | 0.322 / 0.9936 | 0.322 / 0.9936 | 0.9878 |
| viewpoint-1.svg | **EQUIVALENT** | 3/3/0 | +0.49, +0.00 | 0 | 0 | 3/3 (1.00) | no | 0.278 / 0.9938 | 0.278 / 0.9938 | 0.9804 |
| viewpoint-2.svg | **EQUIVALENT** | 6/10/1 | +0.01, -0.20 | 0 | 0 | 10/10 (1.00) | no | 0.394 / 0.9925 | 0.394 / 0.9925 | 0.9877 |
| viewpoint-3.svg | **EQUIVALENT** | 1/0/0 | +0.12, +0.20 | 0 | 0 | 0/0 (0.00) | no | 0.000 / 1.0000 | 0.000 / 1.0000 | 0.9825 |

#### trap-273-doc

`tbls doc pg://postgres:pgpass@localhost:55418/testdb?sslmode=disable -f héllo wörld`

| image | verdict | groups n/e/c | canvas Δ (viewBox) | node Δ | edge path Δ | edge labels shifted (max Δ) | xml:space visible | aligned: diff px % / SSIM | aligned+xml:space: diff px % / SSIM | as viewed: SSIM |
|---|---|---|---|---|---|---|---|---|---|---|
| schema.svg | **EQUIVALENT** | 2/1/0 | +0.20, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.468 / 0.9915 | 0.468 / 0.9915 | 0.9844 |
| public.rooms.svg | **EQUIVALENT** | 2/1/0 | +0.20, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.512 / 0.9916 | 0.512 / 0.9916 | 0.9844 |
| public.reservations.svg | **EQUIVALENT** | 2/1/0 | +0.20, +0.20 | 0 | 0 | 1/1 (1.00) | no | 0.460 / 0.9917 | 0.460 / 0.9917 | 0.9847 |
