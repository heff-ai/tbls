# goslog

Go's user-configurable logging, byte for byte, for the drivers that keep it (ADR-019: logging
the user turns on is a feature, not telemetry). Pure Rust; depends on `crates/gojson` only.

## API

- `slogjson`: Go 1.27.3 `log/slog` `JSONHandler` lines (`line(keys, time, level, msg,
  attrs)`): built-in keys renamed as a `ReplaceAttr` does, attributes in order, groups
  nested, empty groups left out, slog's own string escaping (`appendEscapedJSONString`, with
  GOEXPERIMENT=jsonv2: invalid UTF-8 as a raw U+FFFD).
- `any`: `encoding/json` (v1 API on json/v2) round trips through `any`: `unmarshal`
  (numbers as `float64`, out-of-range numbers are errors, duplicate names: last wins),
  `Any::encode` (`json.Encoder` with `SetEscapeHTML(false)`: sorted keys, Go's float format,
  jsontext escapes), `compact` (`json.Compact`).
- `internallog`: gax-go v2.27.0 `internallog` (and its copy in
  `cloud.google.com/go/compute/metadata`): `GOOGLE_SDK_GO_LOGGING_LEVEL`
  (`debug|info|warn|error` after Go's `strings.ToLower`, a simple per-rune mapping: `İNFO` is
  `info`; fixed by the 2026-12-11 verification, Rust's `to_lowercase` had made it off) → a
  JSON logger with `timestamp` / `severity` / `message`, RFC 3339 local time; `http_request` / `http_response` are
  `internallog.HTTPRequest` / `HTTPResponse` (`processPayload`: `{`/`[` bodies through
  `map[string]any`, other bodies compacted or raw). Users: `crates/gcpauth` (token and
  metadata requests), `drivers-bq-rs`, `drivers-spanner-rs`.
- `zerolog`: `rs/zerolog` v1.35.1 JSON lines (`{"level","time","message"}`, zerolog's own
  escaping). User: `drivers-databricks-rs` (`DATABRICKS_LOG_LEVEL`).
- `prelude`: what Go's package `init` functions write to stderr before `main`
  (databricks-sql-go's logger reports `DATABRICKS_LOG_LEVEL` in every tbls process). The
  front door sets it (`cmd_rs::golog::init`); whatever writes to stderr first flushes it:
  `Sink::Stderr`, the front door's final output, and the drivers' own stderr writers
  (snowflake, databricks, postgres, mysql, awscore, gonet's glibc warnings, cobra-rs
  completion). A command that falls back to the original before writing anything discards it.
- `sink`: stderr (one write per line) or a test buffer. Since wave 11 the sink and the
  prelude write through `gostdio::print` (Go's `os.Stderr`: errors dropped, EPIPE on fd 2
  kills with SIGPIPE, partial writes and EAGAIN as Go).

Timestamps are supplied by the caller (`internallog::TimeFn`; gcpauth formats local time
with `crates/gohttp`'s zone rules), so this crate needs no time-zone code.

## Proof

`tests/internallog_go.rs`: 1,500 generated cases (`tests/probes/gen_corpus.py 7 1500`: JSON
bodies and mutations — duplicate names, out-of-range and long numbers, escapes, invalid
UTF-8, truncation, trailing data, whitespace —, form bodies, random bytes, odd messages,
header names and values) against Go's lines (`tests/probes/slogprobe.go.txt`, gax-go
`internallog` with `GOOGLE_SDK_GO_LOGGING_LEVEL=debug`, Go 1.27.3): 1,500 identical, 0
mismatches (Go's timestamps checked for the RFC 3339 shape). Unit tests cover the float
format, slog escaping and zerolog escaping.

The end-to-end proofs are in the users' READMEs (BigQuery: `drivers-bq-rs/tests/probes/
logcmp.py`; Spanner: `drivers-spanner-rs/tests/fixtures/probes/logcmp.py`).
