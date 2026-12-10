# github.com/goccy/go-graphviz: research for the tbls Go to Rust port

Question: how can the Rust port write ER diagrams (`er.format: svg` (default), `png`, `jpg`) that are byte-for-byte identical to the files tbls writes today?

Sources read (cited by prefix):

* `GG/` = `/root/go/pkg/mod/github.com/goccy/go-graphviz@v0.2.10`
* `WZ/` = `/root/go/pkg/mod/github.com/tetratelabs/wazero@v1.10.1`
* `GOGG/` = `/root/go/pkg/mod/github.com/fogleman/gg@v1.3.0`
* `FF/` = `/root/go/pkg/mod/github.com/flopp/go-findfont@v0.1.0`
* `GOROOT/` = `/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.3.linux-amd64/src` (the toolchain tbls pins; `go.mod:3` says `go 1.27.3`)
* `GV/` = Graphviz 12.1.2 sources fetched from `https://gitlab.com/graphviz/graphviz/-/raw/12.1.2/<path>`
* `CR/<crate>-<ver>/` = crate tarballs from `https://static.crates.io/crates/<crate>/<crate>-<ver>.crate` (wasmtime 51.0.1, wasmtime-wasi 51.0.1, wasmer 7.6.0, wasmi_wasi 2.0.5, png 0.18.1, graphviz-rust 0.9.10, layout-rs 0.1.3) and `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/wasmi-2.0.5`. docs.rs and Debian/Homebrew package pages could not be reached from this session (the proxy refused them), so crate claims cite the crate source.

Claims marked **(verified)** were run in this session (experiments E1 to E6, section 6). Everything else comes from reading the cited source.

---

## 1. TL;DR

| Option | SVG byte-identical? | PNG/JPG byte-identical? | Effort | Main risk |
|---|---|---|---|---|
| **(a) Embed the same `graphviz.wasm`, run it with wasmi/wasmtime** | **Yes (verified, E2)**: 10/10 tbls DOT goldens, a 200-table graph and non-ASCII labels are identical to go-graphviz | Only if the Go raster stack is ported too (see section 4). The wasm does layout only; Go code draws the pixels | SVG: small (~300 lines of Rust; the E2 prototype is ~170) | PNG port size; wasmi is ~3x slower than wazero |
| (b) Link a native Graphviz C library | Only with an exact 12.1.2 build that has no text-layout plugin. Float results can still differ (libm, FMA contraction). Not verified | Same problem as (a) | Medium to high (C build on 3 OSes) | Silent 0.01pt coordinate drift |
| (c) Shell out to `dot` | No in practice: the user's version (the repo's own samples show 2.40.1 against 12.1.2) and the pango text plugin change the output | No: native png goes through cairo/gd, not Go `gg` | Low | Output depends on the host |
| (d) Pure-Rust layout (layout-rs, ...) | No: different algorithm, no HTML-like labels, different SVG writer | No | Very high | Cannot match |

**Recommendation:** use (a) for layout and SVG. Embed the identical `graphviz.wasm` (sha256 `7cc5b0a5f176aeaa69760ed5dc3282ceda2b1b04229b22de77bb0a5eab45578e`) in the Rust binary and run it with **wasmi**. It is pure Rust, an interpreter with no JIT, portable, and adds about 2.7 MB stripped plus the 1.5 MB wasm. Use wasmtime only if wasmi's speed becomes a problem. PNG and JPG are a separate decision: section 4 shows that tbls's own PNG bytes are not stable across Go versions or CPU architectures. The user should choose the acceptance bar (section 7).

---

## 2. How tbls renders today

* tbls pins `github.com/goccy/go-graphviz v0.2.10` (`go.mod:21`), `github.com/tetratelabs/wazero v1.10.1` (indirect, `go.mod:170`), `github.com/beta/freetype v0.0.1` (`go.mod:14`), `golang.org/x/image v0.48.0` (`go.mod:46`), `github.com/fogleman/gg v1.3.0` (`go.mod:117`), `github.com/golang/freetype` (`go.mod:131`) and `github.com/flopp/go-findfont v0.1.0` (`go.mod:116`). The `replace` in `GG/go.mod:20` (to the goccy fork of go-findfont) is ignored, because Go applies `replace` only in the main module (https://go.dev/ref/mod#go-mod-file-replace). tbls therefore uses flopp/go-findfont v0.1.0.
* Formats: the default is `svg` (`config/config.go:29`). Supported formats are `png`, `jpg`, `svg` and `mermaid` (`config/config.go:31`).
* Each image follows this path in `output/gviz/gviz.go:65-99`:
  1. `graphviz.New(ctx)` (`:67`)
  2. if `er.font` is set, a global `graphviz.SetFontLoader` (`:77`)
  3. `graphviz.ParseBytes(dot)` (`:81`)
  4. `gviz.Render(ctx, graph, Format(er.format), wr)` (`:93`)
  5. `Close` on both (deferred)

  `Render` = `Context.Layout(graph, "dot")` + `RenderData(graph, format)` + `FreeLayout` (`GG/graphviz.go:79-93`).
* The DOT that tbls sends uses `fontname="Arial"` for graph, node and edge (`output/dot/templates/schema.dot.tmpl:5-7`). It also uses HTML labels with `<font face="Arial Bold" point-size="18">` (`:19`).
* `er.font` (for example `testdata/font_test_tbls.yml`: `font: ./testdata/mplus-1p-light.ttf`) is loaded by `getFaceFunc` (`output/gviz/gviz.go:160-213`):
  * `.otf` goes through `sfnt.Parse` + `opentype.NewFace` with `DPI: 0, Hinting: 0` (`:181-193`).
  * Any other file goes through `beta/freetype` `truetype.Parse` + `truetype.NewFace` (`:197-210`).

---

## 3. Inside go-graphviz v0.2.10

### 3.1 The embedded wasm
* `//go:embed graphviz.wasm` (`GG/internal/wasm/bind.go:23-24`). File size 1,507,296 bytes. sha256 `7cc5b0a5…5578e` (computed).
* Graphviz version **12.1.2** (`GG/graphviz.version`). The SVG header string is compiled in: `Generated by graphviz version 12.1.2 (20240928.0832)`. These strings were found in the wasm, and the header matches 764 committed SVGs in `sample/` (26 older cloud-driver samples still say `2.40.1 (20161225.0304)`, in `sample/{bigquery_census_bureau_international,snowflake,spanner}`).
* Build: wasi-sdk 24 (`GG/internal/wasm/build/Dockerfile:1`) and the Graphviz release tarball (`:20`), configured with `--enable-ltdl=no --with-ipsepcola=no` (`:23`). Compiled with `clang -Os --target=wasm32-wasi -Wl,--export-all -Wl,--no-entry -Wl,--import-undefined` (`GG/internal/wasm/build/Makefile:47-70`). The result is post-processed with `wasm-opt -Os --strip` (`Dockerfile:39`).
* **Plugins compiled in: only `dot_layout`, `neato_layout` and `core`** (`GG/internal/wasm/build/patch.c:17-21`; `Makefile:174-176`). There is no gd, cairo or pango, so **there is no text-layout plugin**. `gvtextlayout()` returns false when no engine exists (`GV/lib/gvc/gvtextlayout.c:38-44`). `textspan_size()` then falls back to `estimate_textspan_size()` (`GV/lib/common/textspan.c:97-98`). That function multiplies the font size by the hard-coded AFM-style width table: `estimate_text_width_1pt(font, str, bold, italic)` (`textspan.c:46`). Arial maps to the Helvetica metrics (`GV/lib/common/textspan_lut.c:98-100`). Bytes >= 128, such as Japanese text, use the width of a space (`textspan_lut.c:801-815`). Height is `fontsize * LINESPACING` (`textspan.c:41`).
  * **Consequence:** layout, and therefore all SVG geometry, never depends on any TTF on the machine or on `er.font`.
* Imports (parsed from the binary): 111 in total. **45 are `wasi_snapshot_preview1`** and **66 are `env.wasm_bridge_*`** host callbacks: the plugin, IO and discipline trampolines listed in `GG/internal/wasm/bind.go:44-111`. The module defines its own memory (7 initial pages) and exports `memory`, `malloc`, `free`, `_start` and about 2,800 `wasm_bridge_*` functions.

### 3.2 How wazero runs it
* There is one runtime and one module instance per process, created in a package `init()` (`GG/internal/wasm/bind.go:395-2810`):
  * `wazero.NewRuntimeConfig()` selects the compiler where available (`WZ/config.go:175-178`). An optional on-disk compilation cache lives in `$TMPDIR/go-graphviz` (`bind.go:3007-3022`). It affects speed only.
  * The `env` host module holds the 66 callbacks (`bind.go:404-2792`).
  * `wasi_snapshot_preview1.MustInstantiate` (`:2794`).
  * `InstantiateModule(..., NewModuleConfig().WithFSConfig(NewFSConfig().WithFSMount(fs, "/")).WithName("wasi"))` (`:2800-2806`).
* wazero defaults that matter:
  * `_start` is run at instantiation (`WZ/config.go:691`). This runs the C constructors and `main()` (`patch.c:56`).
  * stdout and stderr go to `io.Discard` (`WZ/config.go:531`, `:557`), so Graphviz warnings never reach the tbls user.
  * The random source is a fixed `math/rand` seed of 42 (`WZ/internal/platform/crypto.go:9-17`, chosen in `WZ/internal/sys/sys.go:151-155`).
  * The wall and monotonic clocks are fake (`WZ/internal/sys/sys.go:157-176`). The environment is empty.
* Calling convention (needed to replicate it):
  * Every C entry point is `wasm_bridge_<Name>(args..., retptr)`. The Go side `malloc`s a 4-byte out-pointer, calls the export, then reads a u32 (`bind.go:3092-3109`, `:3173-3175`).
  * Strings in are `malloc`'d, NUL-terminated copies (`bind.go:3608-3617`).
  * Strings out are a `GoString {char* p; int n}` (`GG/internal/wasm/build/bind.c:24`, read at `bind.go:3332-3351`). This is binary safe, which is how PNG bytes come back.
  * Arrays are a `GoSlice {len u32, data ptr}` with an 8-byte element stride (`bind.go:3623-3647`; C side `bind.c:6397-6412`).
  * Go never frees these marshalling buffers. The heap grows for the whole process.
* Key exports used by `Render`:
  * `wasm_bridge_memRead` → `agmemread` (`bind.c:5143-5150`)
  * `wasm_bridge_getContextWithPlugins` → `gvContextPlugins` (`bind.c:6397-6412`)
  * `wasm_bridge_Context_layout` → `gvLayout` (`bind.c:6503-6517`)
  * `wasm_bridge_Context_renderData` → `gvRenderData`, which wraps the result as a GoString (`bind.c:6597-6617`)
  * `wasm_bridge_SymList_default` / `_zero` (`patch.c:37-54`)

### 3.3 Go-side logic that changes output (a port must copy it)
1. **Plugin list.** `gvc.New` → `DefaultPlugins`: Go render engines for `png` and `jpg`, device plugins `png:png` and `jpg:jpg`, and loadimage `png:png` (`GG/gvc/plugin.go:13-41`). They are registered as library `"go"` **in front of** the 3 built-in libraries, followed by a zero terminator (`GG/gvc/gvc.go:122-165`).
   * Devices: `BINARY_FORMAT|DOES_TRUECOLOR` at **96 dpi** (`GG/gvc/device_plugin.go:174-186`).
   * Renderers: `Y_GOES_DOWN|DOES_TRANSFORM`, RGBA_BYTE colours, pad 4 (`GG/gvc/render_plugin.go:256-268`).
   * SVG uses core's `svg` renderer, which never calls back into the host (verified, E1/E2).
2. **`ParseBytes` mutates the graph.** After `agmemread`, `setupNodeLabelIfEmpty` sets `label="\N"` with default `"\N"` (`agsafeset`) on every node whose `label` is empty or unset (`GG/cgraph/cgraph.go:286-299`, `:324-355`; `GG/cgraph/attribute.go:1127-1130`).
   * **This changes the SVG**: a node with `label=""` gets its name drawn (verified, E4).
3. **PNG and JPG are drawn in Go, not in Graphviz.** The `"go"` render plugin (`GG/gvc/image_renderer.go`):
   * `BeginPage` creates `gg.NewContext(int(job.Width()), int(job.Height()))`, an `image.RGBA` that starts transparent (`:45-51`; `GOGG/context.go:83-84`).
   * Ellipses, polygons, polylines and Béziers go through gg paths and the stroke/fill code (`:273-366`). gg rasterises with `github.com/golang/freetype/raster` (`GOGG/context.go:13`, `:396-425`).
   * Text: `TextSpan` → `gg.DrawStringAnchored`, which draws glyph masks through `golang.org/x/image/draw.BiLinear` (`image_renderer.go:119-149`; `GOGG/context.go:697-728`, `:739-750`).
   * `EndPage` → `gg.EncodePNG` = `image/png.Encode` (default compression) (`image_renderer.go:88-117`; `GOGG/context.go:144-145`). For JPG it is `image/jpeg.Encode` at quality 75 (`image_renderer.go:61-65`).
   * The bytes are copied back into the wasm with `job.SetOutputData`, and `gvRenderData` returns them unchanged (`image_renderer.go:100-101`; `GG/gvc/gvc.go:61-73`).
4. **Fonts for PNG and JPG only.**
   * If tbls set a loader, `fontLoader(ctx, job, font)` is called for every text span. It receives `font.Size()`, which is **not** multiplied by zoom or dpi, and it ignores the font name, so bold is lost (`image_renderer.go:166-177`; `output/gviz/gviz.go:77-79`).
   * Otherwise `findfont.Find(fontName)` runs. It first `os.Stat`s the name relative to the CWD, then walks `~/.fonts`, `~/.local/share/fonts`, `/usr/local/share/fonts` and `/usr/share/fonts` on Linux (`FF/fontdirs_unix.go:25`, `:35`), or `~/Library/Fonts`, `/Library/Fonts` and `/System/Library/Fonts` on macOS (`FF/fontdirs_darwin.go:10-12`). It returns an exact file-name match, otherwise the shortest file name that contains the needle (`FF/findfont.go:19-26`, `:66-105`).
   * The file is parsed with golang/freetype at size `font.Size()*zoom` (`image_renderer.go:155-227`).
   * If nothing is found it falls back to the embedded Go Regular font (`:263-271`).
   * **Result:** without `er.font`, PNG text depends on whether the machine has an `*arial*` font: real Arial on macOS, Go Regular on a bare Linux CI.

---

## 4. Why PNG byte-identity is a different problem

The pixels come from Go libraries, and so does the PNG encoding.

* **The encoder bytes are not stable in Go itself.** `image/png` says: "the exact bytes written to w are not covered by the Go 1 compatibility promise. Callers, including tests, should not depend on the exact written bytes" (`GOROOT/image/png/writer.go:593-597`).
  * Go 1.27 replaced `compress/flate`: there are new `level1.go`…`level6.go`, and `DefaultCompression` now maps to `level = 6` → `newFastEnc` (`GOROOT/compress/flate/deflate.go:731-739`; `level6.go:1-8`).
  * **(verified, E5)** The same program built with Go 1.26.12 and with Go 1.27.3 writes **different PNG bytes** (dot_test_a: 13,020 vs 15,002 bytes). The decompressed, filtered scanlines are identical.
  * Other encoder details a port must copy: the adaptive filter heuristic (`writer.go:207`), `zlib.NewWriterLevel` (`:300`), IDAT chunks cut by a 32 KiB `bufio.Writer` (`:552`), and RGBA vs RGB chosen by opacity (`:646-652`).
  * Rust `png` 0.18.1 compresses with fdeflate, flate2 or miniz_oxide (`CR/png-0.18.1/src/common.rs:326-386`; `Cargo.toml:93-101`), so its bytes differ. It can still write pre-compressed chunks with `write_chunk` (`CR/png-0.18.1/src/encoder.rs:659`). Byte-identity needs a port of Go 1.27's deflate (about 4,400 lines in `GOROOT/compress/flate`, excluding inflate) plus `png/writer.go` (668 lines).
* **The pixels depend on the CPU.** The Go spec allows the compiler to fuse multiply-add "possibly across statements" (Go spec, "Arithmetic operators"; `/usr/local/go1.24.7/doc/go_spec.html:5119-5126`).
  * gc does this on arm64 (`GOROOT/cmd/compile/internal/ssa/_gen/ARM64.rules:1799-1807`).
  * On amd64 it fuses only with `GOAMD64>=v3` (`_gen/AMD64.rules:1500-1501`). There is no fusion for wasm (`_gen/Wasm.rules` has no FMA rule).
  * tbls releases darwin and linux for both arm64 and amd64 (`.goreleaser/darwin.yml:18-20`, `.goreleaser/linux.yml:23-25`).
  * gg does float64 geometry: `math.Hypot` in Bézier flattening (`GOGG/bezier.go:16-17`, `:44-46`), and Sin/Cos for ellipses. `math.Hypot`, `Exp` and `Log` use amd64 assembly (`GOROOT/math/hypot_asm.go:9`; `hypot_amd64.s`, `exp_amd64.s`, `log_amd64.s`).
  * So "the Go PNG" is really "the Go PNG on linux/amd64 v1 with Go 1.27.3". Not verified on arm64 here.
* **Size of a faithful Rust port** (non-test Go line counts):

  | Component | Lines |
  |---|---|
  | gg | 1,773 |
  | golang/freetype raster | 1,616 |
  | golang/freetype truetype (glyph loading, unhinted) | 3,741 |
  | beta/freetype truetype (the tbls `er.font` path) | 3,746 |
  | x/image/draw (only the BiLinear Over path is needed) | 10,593 (mostly generated) |
  | x/image sfnt + opentype (for `.otf`) | 5,558 |
  | Go `image/draw` | 1,084 |
  | go-graphviz render plugin + image renderer | 1,755 |
  | flate | 4,397 |
  | png writer | 668 |
  | jpeg writer | 641 |

  The result must also match **pixel for pixel**, including anti-aliasing coverage. That means porting the fixed-point maths exactly, Go's `math` (Sin, Cos, Pow, and the amd64 Hypot), premultiplied-alpha rounding in `image/color` and `draw`, and the findfont search order. Existing Rust rasterisers (tiny-skia, ab_glyph, fontdue) use different algorithms and will not match bytes. Effort: several weeks. Risk: high.
* **Nothing above changes SVG.** For SVG the Go code only passes strings in and out.

---

## 5. Options in detail

### (a) Run the identical `graphviz.wasm` from Rust
**What to replicate** (the E2 prototype does all of this):

1. Embed the exact `graphviz.wasm` with `include_bytes!`. Keep the EPL-1.0 notice with it (licensing below).
2. Instantiate it once per process and call `_start`. wasmi's `instantiate_and_start` runs only the wasm `start` section, so call the `_start` export yourself. wazero calls it automatically.
3. Link the 66 `env` imports. For SVG they are never called, so they can trap (verified, E1/E2).
4. Provide WASI preview1. Observed calls (E3):
   * `clock_time_get(monotonic)` once in `_start`
   * `environ_sizes_get` once
   * `random_get(32)` when HTML labels are parsed, probably expat's hash salt (inferred). Its value does not change the output: E2 used `0x2a` bytes instead of wazero's seeded `math/rand`, and the output was still identical.
   * `fd_write`, if it is ever called, must **discard** output, like wazero's `io.Discard`, so the Rust CLI's stderr matches.
   * A ~70-line hand-written shim is enough. `wasmtime-wasi`'s `WasiCtxBuilder::new()` already defaults to "stdin is closed; stdout and stderr eat all input; no env vars; no arguments; no preopens" (`CR/wasmtime-wasi-51.0.1/src/ctx.rs:50-56`), with preview1 linking at `src/p1.rs:846`. `wasmi_wasi` 2.0.5 wraps wasi-common 36 and wiggle (`CR/wasmi_wasi-2.0.5/Cargo.toml:47-60`).
5. Per render, mirror go-graphviz:
   1. `SymList_default` + `SymList_zero` → `getContextWithPlugins(list, 1)`. Optionally also register the `"go"` plugins for fidelity; E2 shows SVG does not need them.
   2. `memRead(dot)`.
   3. **`setupNodeLabelIfEmpty`**: walk `agfstnode`/`agnxtnode` with the exported wrappers; where `agget(n,"label")` is empty, run `agsafeset(n,"label","\\N","\\N")`.
   4. `Context_layout(gvc, g, "dot")`.
   5. `Context_renderData(gvc, g, "svg", &str, &len)` and read the GoString.
   6. `Context_freeLayout`, `Context_freeContext`, `Graph_close`, matching the deferred `Close`s in `output/gviz/gviz.go:85-92` and `GG/graphviz.go:80-84`.

   Rendering in the same order as tbls (schema, then each table, then each viewpoint; `output/gviz/gviz.go:118-156`: `OutputSchema` at `:125`, tables loop at `:130`, viewpoints loop at `:144`) keeps any process-global Graphviz state, such as the once-only warnings in `textspan_lut.c:804-806`, the same.

**Why it can be byte-identical:** the same compiled Graphviz instructions run in both cases. WebAssembly float arithmetic is deterministic IEEE 754 apart from NaN bit patterns (WebAssembly spec, Numerics, "NaN propagation": https://webassembly.github.io/spec/core/exec/numerics.html). wasm32 has no FMA. wasi-libc's libm and printf are inside the module, so the host's libc never takes part.

**Runtimes:**

| Runtime | Facts from source | Fit |
|---|---|---|
| **wasmi 2.0.5** (MIT/Apache-2.0) | Pure-Rust interpreter. `Linker::func_new` takes dynamic signatures (`wasmi-2.0.5/src/linker.rs:293-305`); `instantiate_and_start` (`:437`). Built in 37 s with `-j 2` (E2). Stripped test binary 2.7 MB (E6) | **Recommended.** Same behaviour on every target, no JIT or W^X issues, small. ~0.6 s for a 200-table schema vs 0.2 s for go-graphviz (E2) |
| wasmtime 51.0.1 (Apache-2.0 WITH LLVM-exception) | Default features include `cranelift`, `component-model`, `gc`, `threads` and more (`CR/wasmtime-51.0.1/Cargo.toml:98-125`). There is a `runtime`-only option, with `Engine::precompile_module` (`src/engine.rs:733`) and `unsafe Module::deserialize` (`src/runtime/module.rs:422`), and a `pulley` interpreter feature (`Cargo.toml:169`; `runtime` at `:175`, `cranelift` at `:84`). `Config::cranelift_nan_canonicalization` exists (`src/config.rs:1677`) | Use if speed matters. Much heavier build and binary; precompiled `.cwasm` is per target. Not built here (the machine is busy) |
| wasmer 7.6.0 (MIT) | `default = ["sys-default"]` = sys + wat + cranelift (`CR/wasmer-7.6.0/Cargo.toml:80`, `:121-124`). Other backends: singlepass, llvm, v8 (`:76-136`) | Works, but has no advantage over the two above |

**Effort:** SVG in about 1 to 2 days: a `gviz-wasm` crate of ~300 lines (bridge + WASI shim + label fix-up), plus golden tests against `testdata/*.dot.golden` and `sample/**.svg`.

**Risks:**
* Speed: wasmi is about 3x slower than wazero's compiler.
* Heap-layout sensitivity: not seen. E2 makes a different `malloc` sequence from Go and still matches.
* go-graphviz upgrades: pin the wasm hash, and update it together with Go tbls.

**Binary size:** +1.5 MB wasm + ~2.7 MB wasmi/std (E6).

**Licensing:** the wasm is Graphviz under **EPL-1.0** (`GV/LICENSE:1`). go-graphviz says "the `graphviz.wasm` follows the license adopted by Graphviz (Eclipse Public License)" (`GG/README.md:146-148`), and its Go code is MIT (`GG/LICENSE`). tbls already ships this same object code, so (a) changes nothing legally. Under EPL-1.0 §3 an object-code distributor must state that the source is available and how to get it: link the 12.1.2 tarball and go-graphviz's Dockerfile. Expat 2.6.3, which is linked in (`Dockerfile:17-18`), is MIT.

### (b) Link the system or a vendored Graphviz C library
* Crates exist: `graphviz-sys` 1.0.1 (MIT, "Low level bindings to graphviz"), `gvc-sys` 0.1.1 (2020) and `graphviz-ffi` 0.1.2 (2021) (crates.io API). All need a C libgvc.
* **System library:** whatever version the distro ships. The `sample/` SVGs show tbls once produced `2.40.1` output, which differs even in the header comment. The system build also normally loads the pango/cairo plugins, so text is measured with real fonts (`gvtextlayout.c:24-44`), unlike the wasm's estimate. **Cannot be byte-identical.**
* **Vendored 12.1.2 built by `build.rs`** with only dot_layout + core preloaded, as in `patch.c`, so the estimator is used. Remaining differences:
  1. libm: wasi-libc uses musl's math code, while a native build uses glibc, the macOS libm or the UCRT. Results can differ by 1 ulp for `sin`, `cos`, `atan2`, `pow` and so on (wasi-libc being musl-based is from memory, not checked here).
  2. FMA contraction: GCC's default `-ffp-contract=fast` and clang's `on` fuse on arm64 (https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html#index-ffp-contract).
  3. Different compiler and optimisation choices around float.

  Mitigations: build with `-ffp-contract=off` and route libm calls to the Rust `libm` crate (0.2.16, "libm in pure Rust"). Even then it is unproven, has to be checked on every OS and arch, and means building ~300 C files plus expat on Windows too.
* PNG: a native build would use cairo or gd, so it is no help. The Go raster port is still needed.
* Licensing: the same EPL-1.0 obligations, now for statically linked code.
* Verdict: more work and less certainty than (a).

### (c) Shell out to `dot`
* `graphviz-rust` 0.9.10 does exactly this: `Command::new("dot")` (`CR/graphviz-rust-0.9.10/src/cmd.rs:72-78`, `src/lib.rs:245`), behind the default `graphviz-exec` feature (`Cargo.toml:41-43`).
* Output depends on the user's Graphviz version and plugins. Debian and Homebrew versions could not be checked here (proxy). The pango text-layout plugin changes text widths, and the header line names the local version. A packaged `dot -Tpng` uses cairo or gd.
* It also adds a runtime dependency that tbls does not have today.
* **Not byte-identical. Rejected.**

### (d) Pure-Rust layout
* `layout-rs` 0.1.3 (MIT) has its own Sugiyama-style layout (`CR/layout-rs-0.1.3/src/topo/`). It has no HTML-like label support: no `<table>` or `<font>` handling in `src/gv/parser` or `src/gv/builder.rs`, and tbls depends on these (`schema.dot.tmpl:19`). It writes its own SVG header (`src/backends/svg.rs:131-132`).
* No pure-Rust crate re-implements Graphviz's network-simplex, mincross and spline routing to the bit.
* **Cannot match. Rejected.**

---

## 6. Experiments (scratch only, nothing in the repo)

The scratch code lives in `/tmp/claude-0/s/471792556918/scratchpad/{exp,exp126,rexp}`, which may be cleaned up.

* **E1 (Go, wazero, raw exports):** a program instantiates the same `graphviz.wasm`, makes every `env` import panic, registers only the default 3 plugin libraries plus a terminator, and calls `memRead` → `Context_layout("dot")` → `Context_renderData("svg")`.
  * Byte-identical to go-graphviz for all 10 `testdata/*.dot.golden` files (`dot_test_*`, `dot_template_test_*`, viewpoints 0-3, `hidedef`, `hide_not_related_column`).
  * With `"png"` it fails, because no png plugin is registered.
* **E2 (Rust, wasmi 2.0.5):** the same call sequence plus a 45-function WASI shim, all 10 renders in **one** instance.
  * **10/10 byte-identical.** A synthetic 200-table, 199-edge HTML-label graph (780,417-byte SVG) and a non-ASCII label graph were also identical.
  * Timing on a busy machine: per graph 1-15 ms; 200 tables 0.62 s in Rust/wasmi vs 0.21 s wall for the whole Go process (wazero compiler with a warm cache). Instantiation + `_start` took 15 ms.
* **E3 (WASI usage):** wazero's `experimental/logging` listener showed only `clock_time_get`, `environ_sizes_get` and `random_get` (with HTML labels). No file or `fd_write` calls on the SVG path.
* **E4:** `digraph g { a [label=""]; b [label="B"]; a -> b; }`. go-graphviz draws `<text ...>a</text>`; raw wasm without `setupNodeLabelIfEmpty` does not. The fix-up must be ported.
* **E5:** the go-graphviz PNG of `dot_test_a` / `dot_test_schema` is deterministic across runs (3/3 identical). It differs between Go 1.26.12 and Go 1.27.3 builds (13,020 vs 15,002 bytes; 21,177 vs 24,640 bytes), while the zlib-decompressed IDAT is identical. Output is 463x556 8-bit RGBA.
* **E6:** stripped size of the wasmi test binary is 2,717,856 bytes, without the embedded 1.5 MB wasm.

---

## 7. Recommendation

1. **SVG (the default format): option (a) with wasmi.** Embed the same `graphviz.wasm` byte for byte; record its sha256 and Graphviz 12.1.2 in the port's notes. Copy the go-graphviz call sequence, `setupNodeLabelIfEmpty` and the render order. Use a discard-all WASI shim. Gate it with byte-for-byte golden tests: the `testdata/*.dot.golden` → SVG files produced by Go tbls, plus `sample/**.svg`. Switch to wasmtime only if a real schema shows wasmi is too slow. `er.font` has **no effect** on SVG, so the Rust SVG path can ignore it.
2. **PNG and JPG: ask the user to choose the bar.** Facts for that decision:
   * Go tbls's own PNG bytes change between Go versions (E5) and are not promised stable (`writer.go:593-597`).
   * They can change between amd64 and arm64 (FMA).
   * Without `er.font`, they change with the fonts installed on the machine (findfont).

   Suggested bar: identical **decoded pixels** compared with a pinned reference (linux/amd64, Go 1.27.3, `er.font` set to a repo TTF such as `testdata/mplus-1p-light.ttf`). If exact bytes are still required, add a mechanical port of Go 1.27 `compress/flate` level 6 + `image/png` writer (~5k lines). Either way, the pixels need a port of the gg + golang/freetype raster + truetype/beta-freetype + x/image/draw path, driven by the ~28 Go render-plugin and loadimage callbacks the wasm already makes (`GG/gvc/init.go:8-60`, `GG/gvc/image_renderer.go`). This is several weeks of work. It is the same with (a) or (b), because Graphviz never draws the pixels.
3. Do not use (b), (c) or (d) for this bar.
