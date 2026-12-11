# cmd-rs

Rust port of tbls `cmd/` (the commands `doc out ls lint diff coverage` and their data
sources), called by the front door after cobra-rs parsed the command line. Notes on
individual areas are in the HANDOFF and the crates it calls; this file records the
cross-cutting behaviour of the command layer.

## Wave 9 (2026-12-11): Go panics, DEBUG, `.pgpass` warnings

- Go panics (ADR-024): an error of a lower crate whose site recorded a Go crash
  (`godiag::crash`) reaches the front door, which prints Go's first stderr line and exits 2.
  `out` keeps what a template wrote before the panic (stdout or `-o`). `doc` with a template
  Go's `template.Must` rejects answers too (verifier, 2026-12-11; was a decline): Go's first
  line and exit 2 after the paths written so far; Go's half-written files (README.md, ER
  images, an empty page) are not reproduced, as the port checks templates before it writes
  (deliberate deviation, ADR-024; probe kind `crashdoc`). Snowflake DSN without a schema path: login,
  logout (`db.Close()` while unwinding), then the crash (`source.rs`).
- `DEBUG=1` (ADR-025): no decline any more. `answer::print_error` prints the error line as
  without `DEBUG` and puts `godiag::debug::report` on stderr (`Done::stderr`); errors entering
  the command layer are recorded as raise sites. External drivers run under `DEBUG` too.
- lib/pq's `.pgpass` permission warnings are deferred (`golog::init` calls
  `pq::conn::defer_warnings`): written with the init-time lines when the port answers, dropped
  when it falls back (the original prints its own), so they appear exactly as often as Go
  prints them (checked on a throwaway trust-auth PostgreSQL: answered `out -t json` 1 = Go 1;
  a decline after the analysis 1 = Go 1, was 2).
- Proof: `tests/probes/crash_order.py` (front door vs `./tbls`; 35 cases at first, 39 after
  the verifier turned the `doc` decline into 5 `crashdoc` cases: 31 approved
  deviations (crash first line, one of Go's map orders, DEBUG), 3 identical, 1 expected
  decline, 0 mismatched).
