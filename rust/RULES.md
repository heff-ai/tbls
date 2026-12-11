# Port rules

Behavior the port must keep exactly, learned from corrections. Every agent prompt rust-anything writes includes these rules. Edit them by hand, or add one with `rust-anything rules --add`.

- Pure Rust first (ADR-011): prefer native Rust crates over embedded WASM, C libraries, FFI and external executables; list any unavoidable exception in DECISIONS.md for the user's approval before using it.
- Cosmetic or dependency-upgrade differences (e.g. Graphviz 12 to 16 SVG markup) may be accepted over byte-for-byte output (ADR-011): show they are cosmetic, review them, record an ADR, then re-record the affected cases; data, structure, errors and exit codes stay exact.
- ER diagrams (SVG, PNG, JPG) are rendered with graphviz-pure (ADR-009), never go-graphviz's WASM, C Graphviz or the dot executable.
- Pure Rust covers transitive dependencies too (TLS, cryptography, cloud SDKs): before adding a crate, check its tree for *-sys crates, cc/bindgen build scripts, links=, bundled C/asm (e.g. ring, aws-lc-rs, openssl, libsqlite3-sys) and WASM; any such dependency needs the user's approval first (ADR-011).
- Built-in functionality never runs external executables; only the approved extensibility features do (tbls-<name> subcommands, tbls-driver-<name> drivers).
- ER diagram changes may be cosmetic, but a readability regression (a label overprinting text, missing glyphs, wrong font) must be fixed before fixtures are re-recorded (ADR-012).
- Never rebuild or modify testdata/testdb.sqlite3 or other recorded inputs: they must equal the snapshots in rust/app-cases/files; build scratch databases elsewhere.
- When er.font is set, all PNG/JPG diagram text uses that font and the layout measures text with it (ADR-014); Arimo is only the default and the glyph fallback.
- Never create files under testdata/ or sample/ (they are snapshotted into the recording): run probes from a scratch copy; SQLite creates a missing database file on open.
- No incidental telemetry (ADR-019): never reproduce upstream dependencies' background telemetry, analytics, usage reporting or monitoring unless user-facing functionality needs it; record each dropped behaviour in ADR-019 and the crate README. Keep authentication, diagnostics and user-configurable logging (they are features).
- Do not keep Go fallbacks (declines) merely to reproduce Go-specific crashes, runtime behavior, nondeterminism or internal diagnostics (user, 2026-12-11): replace them with deterministic, graceful Rust behavior that keeps the user-visible error message and exit code; only user-facing functionality must be preserved.
- Priority order (user, 2026-12-11): pure Rust, deterministic output, reproducibility, privacy, security and preservation of user-facing functionality come before incidental Go implementation details; never silently downgrade authentication or TLS, and never print credentials or secrets (including under DEBUG=1).
- Never put token-shaped literals in the repository, even fake ones in tests (dapi + 32 hex, ghp_/gho_ + 36, AKIA + 16, xox?-, JWTs, PEM private keys): GitHub push protection rejects them. Assemble fake secrets at run time (format!("{}...", "dapi")) or generate them in scratch.
- No CI (user, 2026-12-11): do not add or change GitHub Actions workflows; local runs stand in for CI: native Linux build/test, cargo check and clippy -D warnings for x86_64-apple-darwin, aarch64-apple-darwin and x86_64-pc-windows-gnu, and a maintained list of what needs a live Mac/Windows check.
