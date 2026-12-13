# output-xlsx-rs

Rust port of tbls `output/xlsx` (`tbls out -t xlsx`) with the part of
github.com/loadoff/excl it uses, kept in memory instead of excl's temporary directory.
Hand-written crate (ADR-008) on `schema-rs` and `config-rs`; pure Rust (miniz_oxide,
unicode-normalization; `gosys` and `godiag` from `rust/crates`).

## What equals Go, and how it is proved

- Every workbook part (`[Content_Types].xml`, `_rels/.rels`, `xl/_rels/workbook.xml.rels`,
  `xl/sharedStrings.xml`, `xl/styles.xml`, `xl/theme/theme1.xml`, `xl/workbook.xml`,
  `xl/worksheets/sheetN.xml`) byte for byte, members in excl's order, every zip record field
  but compressed sizes and offsets (ADR-015): `tests/differential.rs` replays 7,025 cases
  recorded from the Go packages (7,530 workbooks, 76,345 parts, 0 mismatches, 0
  unsupported). See `tests/fixtures/README.md`.
- Sheet-name keys (excl reopens a sheet whose `strings.ToLower(NFKC(name))` matches):
  `src/gonorm.rs` is Go's x/text NFKC algorithm (with its stream-safe CGJ insertion) on
  properties checked rune by rune against Go; `tests/fold.rs`.
- Zip64 records exactly as Go 1.27 `archive/zip`: `tests/zip64.rs`.
- The temporary-directory side effects and errors (`go_temp_files`): `lib.rs` tests
  (injected create/write failures); front door vs Go `./tbls` with a tmpfs `TMPDIR` of
  0-320 KiB free and with low `ulimit -n` (ADR-028 verification).

## Deliberate differences (approved)

- Deterministic bytes (ADR-028, D15): relationship ids are `rId3`, `rId4`, ... instead of
  Go's clock-and-random ids, so every run writes the same workbook
  (`tests/deterministic.rs` pins one). Compare a Go and a Rust workbook with
  `cargo run --example xlsx_compare -- <go.xlsx> <rust.xlsx>`.
- Deflate by miniz_oxide instead of Go's `compress/flate` (ADR-015): compressed bytes differ.
- Temporary directory (ADR-028): the probe directory is `excl_<n>` (Go: `excl_<clock><random>`),
  so the `mkdir` error names a fixed path. A failed write of the temporary copy fails the
  command (`write <dir>/tbls.xlsx<random>: ...`, exit 1; Go has failed staging by then).
- Go's workbook depends on the temporary directory, the port's never does (ADR-028, for the
  user's review): with an unclean `TMPDIR` (`./tmp`, `.`, `/tmp//`, `/a/../tmp`) Go names
  every member with the staging path; with a nearly full `TMPDIR` or few file descriptors
  Go prints the errors on stdout and writes a truncated workbook (exit 0) where the port
  writes the whole one.

- Go leaves a copy of the workbook, `$TMPDIR/tbls.xlsx<random>` (0600), behind on every
  run. The port creates and writes it the same way (so the same failures happen: a missing
  or full temporary directory) and removes it at once: a deliberate deviation for privacy
  (the copy holds the schema; ADR-019 style, ADR-028 addendum). Test: `lib.rs`
  `temp_files_like_go` (`assert!(!p.exists())`).

No fallback to Go: `Error::Unsupported` only carries Go's crashes (D7: a temporary copy
that cannot be created, Go's nil `*os.File`; a nil trigger).

## Example

`cargo run --example xlsx -- <schema.json> <out.xlsx> [config.yml]` writes the workbook of a
schema JSON.

## Integration pass (wave 11, 2026-12-13)

- `createTableSheet` raises Go's nil dereference (D7) for a column relation whose table is a
  nil pointer (Databricks FK of an unanalyzed table).
