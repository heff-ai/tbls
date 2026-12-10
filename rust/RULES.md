# Port rules

Behavior the port must keep exactly, learned from corrections. Every agent prompt rust-anything writes includes these rules. Edit them by hand, or add one with `rust-anything rules --add`.

- Pure Rust first (ADR-011): prefer native Rust crates over embedded WASM, C libraries, FFI and external executables; list any unavoidable exception in DECISIONS.md for the user's approval before using it.
- Cosmetic or dependency-upgrade differences (e.g. Graphviz 12 to 16 SVG markup) may be accepted over byte-for-byte output (ADR-011): show they are cosmetic, review them, record an ADR, then re-record the affected cases; data, structure, errors and exit codes stay exact.
- ER diagrams (SVG, PNG, JPG) are rendered with graphviz-pure (ADR-009), never go-graphviz's WASM, C Graphviz or the dot executable.
