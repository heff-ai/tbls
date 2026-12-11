//! What the Rust tbls prints where the Go original prints Go-runtime-only diagnostics.
//!
//! - [`crash`]: a Go `panic` (or the runtime's fatal `stack overflow`) at an input the port
//!   reproduces is an ordinary Rust error path (ADR-024): the site records the crash and
//!   returns its crate's error; the front door prints Go's first line (`panic: <message>`)
//!   on stderr and exits 2. Go's goroutine dump (addresses, Go file names) is not printed.
//! - [`debug`]: `DEBUG=1` (ADR-025). Go's `printError` appends `k1LoW/errors` stack frames
//!   (`file.go:123`); the Rust tbls prints the same error line as without `DEBUG`, then a
//!   Rust-native diagnostic on stderr: the error's cause chain and a
//!   [`std::backtrace::Backtrace`] captured where the error was raised.
//! - [`redact`]: credentials and secrets are removed from every diagnostic this crate prints
//!   (DSN passwords and userinfo, tokens, keys, `Authorization`/cookie headers, private key
//!   material, and the values of secret-looking environment variables).
//!
//! No `unsafe`, no `panic!`/`unwrap` on any path; the global state is two mutexes.

pub mod crash;
pub mod debug;
pub mod redact;
