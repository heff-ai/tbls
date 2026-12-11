# output-gviz-rs

Rust port of tbls `output/gviz/gviz.go`: the ER diagram images `tbls doc` writes
(`schema.<fmt>`, `<table>.<fmt>`, `viewpoint-<id>.<fmt>`) and `tbls out -t svg|png|jpg`
prints, for `er.format` `svg`, `png` and `jpg`. Hand-written crate (ADR-008). The DOT is
`output-rs`' port of `output/dot` (byte for byte Go's); it is rendered in pure Rust with
graphviz-pure 1.2.0 (Graphviz 16.1.0) instead of go-graphviz (Graphviz 12.1.2 as WASM),
as ADR-009 and ADR-012 decided. Review and evidence:
[research/graphviz-pure-review.md](../research/graphviz-pure-review.md), section
"Fixes in output-gviz-rs".

## API (`output_gviz_rs`)

```rust
// tbls doc: after ModifySchema, when c.need_to_generate_er_images()
pub fn output(s: &Schema, c: &Config, force: bool, stdout: &mut dyn Write) -> Result<()>;

// tbls out -t svg|png|jpg (set c.er.format to the -t value first, as cmd/out.go does)
pub struct Gviz<'a>;
Gviz::new(&Config)
impl output_rs::Output for Gviz      // output_schema(wr, s), output_table(wr, s, t)
Gviz::output_viewpoint(wr, &Viewpoint)
Gviz::{schema_image, table_image, viewpoint_image} -> Result<Vec<u8>>

pub fn image_files(s: &Schema, er_format: &str) -> Vec<ImageFile>;  // names, Go order
pub mod render;   // render(dot, ImageFormat, Option<&CustomFont>), render_svg, render_raster,
                  // *_with(.., fix_labels), render_raster_svg, moved_labels, label_stats,
                  // raster_label_stats
pub mod fonts;    // resolve_er_font(keyword) (Go getFaceFunc), drawing(..), database(..),
                  // style_text(svg, Bold), usvg_options(..)
pub mod measure;  // Measurer: graphviz-pure TextMeasurer with the drawing fonts (ADR-014)
pub mod textfit;  // check(dot, fmt, font): each drawn text against its cell/label box
pub mod labels;   // keep_labels_off_tables(&mut Graph), stats(&Graph)
pub use schema_rs::{Error, Result};
```

`output` follows `gviz.Output`: `filepath.Abs(docPath)`, "output ER diagram files already
exists" without `force`, `MkdirAll(0755)`, then for each image: print
`filepath.Join(docPath, name)`, create the file (`0644`, truncate), write it. Every image is
rendered before the first side effect, so `Error::Unsupported` leaves nothing behind (no
line, no file); a Go error happens where Go reports it, after the lines and empty files Go
printed and created before it (a template execution error, `er.font` not found or not
parsable: Go resolves the font for every format, SVG included).

`Gviz::output_*` write nothing on error (Go renders from a buffer).

### What returns `Unsupported`

- `er.format` other than `svg`, `png`, `jpg` (tbls validates it before).
- Whatever `output-rs` returns `Unsupported` for (user `templates:` for dot, ...).
- DOT with an empty HTML text element (`<font ...></font>`, `<b></b>`, ... as tbls'
  template writes for a table whose name is empty, e.g. a BigQuery table listed from
  another dataset): Graphviz 12.1.2 in go-graphviz rejects it as an HTML syntax error and tbls
  fails with go-graphviz's first buffered message (`syntax error in line 1 ...` or an
  earlier `Warning: no value for width of non-ASCII character 194 ...`), while
  graphviz-pure draws it (`render::empty_html_text_element`; Go probe
  `tests/fixtures/generator/emptyelem_main.go.txt`). Found by the BigQuery front-door
  matrix (`drivers-bq-rs/tests/probes/frontdoor.py`, cases `crossref`, `fullid`).
- A graphviz-pure error (tbls' own DOT otherwise never makes Graphviz fail; go-graphviz's
  messages are not reproduced), DOT that is not UTF-8, a stdout or file write error, an errno whose
  Go text is not in the table (`gostd.rs`).
- `er.font`: an `.otf` that does not load (x/image/font/sfnt's messages are not
  reproduced), a `.ttf` freetype accepts but fontdb does not, a font on which Go's
  freetype parser would index out of range (Go panics).

## The image path (differences from go-graphviz, all reviewed in ADR-012)

- SVG: graphviz-pure's SVG of the DOT, byte identical to C Graphviz 16.1.0 (checked on all
  306 recorded diagrams with C 16.1.0 built from source as an oracle).
- Label fix (`labels.rs`, render time only, the DOT is not changed): a tail/head label that
  Graphviz placed over a table's text is moved to the first free position among Graphviz's
  own candidates around its port. 37 labels in 35 of the 306 recorded diagrams; every
  other diagram is byte identical to graphviz-pure's output.
- PNG/JPG: Graphviz's cairo SVG (`GraphJobs::render_raster_svg_as`) of a layout whose text
  is measured with the fonts it is drawn with, drawn with resvg 0.48 (ADR-014). Size: the
  page (drawing + `pad`) at 96 dpi, rounded from the unrounded page as Graphviz does; PNG
  over 32767 px is scaled down like cairo; JPG is quality 90 on white.
- Measured layout (`measure.rs`): graphviz-pure-core 1.2.0 is vendored with one patch, a
  pluggable text measurer (`rust/vendor/PATCHES.md`, wired with `[patch.crates-io]` here, in
  `rust/cmd-rs` and in `rust/app`). Parse, layout, label fix and rendering of a raster image
  run under a `Measurer`, which lays each span out with usvg exactly as it will be drawn
  (Graphviz's `<text>` attributes and escaping, the same fontdb, fallback and harfrust
  shaping with kerning) and returns its advance width. The SVG path installs no measurer:
  its output is graphviz-pure's, byte for byte as before (284/284 recorded SVGs).
- Fonts (`fonts.rs`, `fonts/`): without `er.font`, `Arial`/`Helvetica`/`Times`/generic
  families are Arimo Regular or Bold by weight, `Arial Bold` (table names) Arimo Bold
  (Pango's reading of that name). With `er.font` (path, or a system font keyword matched as
  `k1LoW/ffff` does: `fontdir` directories, `sahilm/fuzzy` with Go's `sort.Stable`) every
  family is drawn with that font, as go-graphviz did; the bundled faces only draw the
  characters it lacks. Bold text uses the font itself when it is bold, its `wght` axis when
  it is variable, else a synthetic bold like FreeType's (stroke and advance + 1/24 em),
  measured the same way. SVG output does not depend on `er.font` (as in Go).

Bundled fonts: Arimo 1.341 Regular and Bold (static instances of Arimo[wght], subset,
2 x 146 KB), SIL OFL 1.1: [fonts/OFL.txt](fonts/OFL.txt), provenance and commands in
[fonts/SOURCES.txt](fonts/SOURCES.txt). The crate's license expression is `MIT AND
OFL-1.1` for that reason.

Pure Rust: the dependency tree (67 crates, no crate added by the measured layout) has no `*-sys`, `cc`, `bindgen`, `links =`,
C/C++/assembly or WASM; the 5 build scripts (crc32fast, libm, slotmap, proc-macro2,
quote) only ask `rustc` for its version. fontdb is built without fontconfig or memmap.

## Proof (`cargo test`, no Go or database needed)

Fixtures (`tests/fixtures/`) come from the Go probe (`tests/fixtures/generator/*.txt`, run
outside the repository from a copy of `rust/app-cases/files` against the compose
databases):

| file | what |
|------|------|
| `cases.json` | the 28 recorded `tbls doc` cases with ER images: args, env, config, and for each of the 306 images the path Go wrote, its DOT, the recorded fixture's sha256 (the probe checked go-graphviz's render of the DOT equals it, 306/306), PNG width/height |
| `schemas/<case>.json` | `datasource.Analyze`'s schema before `ModifySchema` |
| `dots/<case>/<image>.dot` | the DOT Go fed go-graphviz |
| `testdata/*.yml` | the configs the cases load |
| `errors.jsonl` | Go's real `gviz.Output` in 12 scenarios (success svg/png+font/jpg, existing files, doc path or parent is a file, image path is a directory, `er.font` not found / not TrueType / OpenType magic in a `.ttf`, `er.font` with svg): stdout, error, files left |

- `tests/dot.rs`: config-rs `Load` (with `loadDocArgs`) + schema-rs `load_json` +
  `ModifySchema` + output-rs dot give Go's DOT byte for byte for all 306 images, and the
  image names joined to the doc path are the paths Go wrote. The MySQL foreign key to a
  table of another database (`doc-detect-relations`), which Go's JSON cannot carry, is
  rebuilt as the driver builds it.
- `tests/svg.rs`: without the label fix the SVG equals `graphviz_pure::render_dot` for all
  306; with it, only the moved edge-label `<text>` lines differ (35 images, 37 labels,
  including the two regressions of ADR-012); no image gets more labels over a table, over
  another label or crossed by an edge (totals 193 -> 156 over table text, 254 -> 239
  crossed, 0 -> 0 over labels, of 620 labels with text); the 22 PNG are their page at 96
  dpi and have go-graphviz's heights (widths follow the measured text); JPG has the PNG's
  size.
- `tests/raster.rs`: every drawn text of the 22 recorded PNG diagrams, with their own font
  setting and with the other one (M+ 1p for `doc-png`, the bundled faces for `doc-font`),
  lies inside its table cell or head/tail label box (advance box horizontally, ink
  vertically, 0.02 pt tolerance) and texts on one cell line do not overlap; `er.font`
  serves every family; synthetic bold markup; the 284 SVG equal the pre-patch output
  (`tests/fixtures/svg-fnv64.txt`) with and without `er.font`.
- `tests/output.rs`: `output` in the 12 Go scenarios: same stdout, same error text, same
  files (and the same empty files where Go failed after creating one).
- Unit tests: fuzzy matcher and Go's `sort.Stable` with a `>=` Less, freetype's parse
  errors, bundled faces resolve (`Arial` 400, `Arial Bold` 700), `MkdirAll` errors, label
  geometry, entity decoding.

Development tool: `cargo run --release --example render -- <svg|png|jpg> <font-or-"">
<in.dot> <out>...` (`NO_LABEL_FIX=1` switches the label fix off, `LABEL_STATS=1` prints
label statistics).

## Doc paths that are not UTF-8

In the front door's escaped run (`c.escaped()`, `config_rs::argbytes`), `gostd::mkdir_all`,
`create` and `lexists` use the bytes the escapes in `c.doc_path` stand for; the printed paths
keep the escapes, which `cmd-rs` turns into Go's bytes.

## Text that is not UTF-8 (ADR-018)

An ER image of a schema with `holds_go_bytes()` declines: go-graphviz hands the bytes to
Graphviz C, whose HTML labels then fall back to plain text, so edges to their ports fail with
`node NAME, port PORT unrecognized` after the image is written (exit 1). Not modelled yet.
