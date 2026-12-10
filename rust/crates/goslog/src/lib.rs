//! Go's user-configurable logging, byte for byte, for the drivers that preserve it (ADR-019:
//! logging the user turns on is a feature, not telemetry).
//!
//! - [`slogjson`]: `log/slog`'s `JSONHandler` line format.
//! - [`any`]: `encoding/json` round trips through `any` (`json.Unmarshal` into
//!   `map[string]any`, `json.Encoder` with `SetEscapeHTML(false)`, `json.Compact`).
//! - [`internallog`]: gax-go's `internallog` (`GOOGLE_SDK_GO_LOGGING_LEVEL`) and its
//!   `HTTPRequest` / `HTTPResponse` values.
//! - [`sink`]: stderr or a test buffer.
//! - [`prelude`]: what Go's package `init` functions write to stderr, written before the
//!   first stderr output of a command the port answers.
//! - [`zerolog`]: `rs/zerolog` JSON lines (databricks-sql-go's logger).

pub mod any;
pub mod internallog;
pub mod prelude;
pub mod sink;
pub mod slogjson;
pub mod zerolog;

pub use sink::Sink;
pub use slogjson::{Attr, Level, Value};
