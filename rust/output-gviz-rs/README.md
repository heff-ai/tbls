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
rendered (in Go's order) before the first side effect; a Go error happens where Go reports it, after the lines and empty files Go
printed and created before it (a template execution error, `er.font` not found or not
parsable: Go resolves the font for every format, SVG included).

`Gviz::output_*` write nothing on error (Go renders from a buffer).

### No fallback to Go

Nothing in this crate declines. `Error::Unsupported` only carries a recorded Go crash
(`godiag`, D7): an `er.font` on which Go's freetype or x/image/sfnt parser indexes or
slices out of range (Go panics; first line and exit 2), and what output-rs records (a user
template Go cannot parse). Everything else is Go's result:

- A schema holding text that is not UTF-8 (ADR-018): the image is written, then tbls fails
  with go-graphviz's last Graphviz 12 message (`node NAME, port PORT unrecognized`, ...),
  exit 1, for svg, png and jpg and in `tbls doc` (`gv12.rs`, `tests/gv12.rs`: 49 DOTs
  against Go's messages; front door vs `./tbls` on the generator's databases: same stdout,
  exit code and files).
- An empty HTML text element in a label (`<font ...></font>`, `<b/>`, from a table with an
  empty name): Graphviz 12.1.2's `syntax error in line N ...`, reproduced over graphviz-pure
  (`gv12.rs` sentinels).
- `er.font`: every font Go's parsers accept is drawn (a TrueType font without a `name`
  table, which fontdb does not list, is registered under the drawing aliases with its
  `OS/2` weight); every font they reject gives Go's error (`freetype: invalid TrueType
  format: ...`, `freetype: unsupported TrueType feature: kern version: N`, `cmap format`,
  `language`, encodings; x/image/sfnt's texts for `.otf`), checked on 413 mutated fonts
  against Go (`tests/fixtures/go_freetype_mutations.jsonl`, `tests/fonts.rs`); `listFonts`
  read errors are Go's `open`/`read` `*PathError`.
- Write errors are Go's `write <path>: <errno>` / the errno text; a JPEG of 65,536 pixels or
  more per side is image/jpeg's `jpeg: image is too large to encode`; a drawing larger than
  one pixmap is drawn in strips.
- A drawing of more than usvg's 1,000,000 XML nodes (the PNG/JPG ER diagram of a very large
  schema; cairo has no such limit) is cut between sibling elements into parts that keep
  their ancestors' tags and drawn one after the other onto the same pixmap: the same pixels
  (`render::part_tests`).
- An empty page (a template drawing an empty graph with `pad=0`): Go's 0x0 JPEG
  (image/jpeg frame, no scan data, `src/go_empty.jpg`) and an empty PNG file, exit 0. Go's
  go-graphviz fails from about the 17th empty PNG in one run with `failed to read wasm
  memory: ...` (wasm memory corruption, class G): the port keeps writing empty files.
- A template that changes the schema in place (output-rs) changes the later images and
  their file names: each image reads `output_rs::tmpl::current(s)`, as Go re-reads
  `s.Tables[i]`.
- `er.format` outside svg/png/jpg never reaches the renderer (tbls validates it): an
  internal error if it did.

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
- Parse state across images (`render.rs` `LEXER_CARRY`, W12): go-graphviz's cgraph lexer
  keeps the rest of the line after the last successfully parsed graph's closing brace and
  lexes it first in the next parse of the process (a failed parse flushes it). In `doc` that
  is the `"\n"` after the schema image's `}`, so a syntax error in a later image's DOT is
  reported one line further down (`syntax error in line 2 near ...`). The port prepends the
  same bytes (thread-local state; checked with a go-graphviz 0.2.10 probe).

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

An ER image of a schema with `holds_go_bytes()` is rendered from Go's bytes: expat rejects
the HTML label of every node holding such bytes, Graphviz falls back to a plain label, and an
edge to a port of such a node warns `node NAME, port PORT unrecognized`; go-graphviz writes
the image and returns its last message, so tbls fails with it after the image (exit 1). The
port does the same (`gv12.rs`; see "No fallback to Go").
