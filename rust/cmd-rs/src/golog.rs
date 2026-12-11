//! What Go's package `init` functions write to stderr before tbls' `main` runs (user-
//! configurable logging, ADR-019), for the front door to write first when it answers a
//! command: databricks-sql-go's logger reports `DATABRICKS_LOG_LEVEL`
//! (`drivers_databricks_rs::zlog`). No other linked package writes at init.
//!
//! It also holds lib/pq's `.pgpass` permission warnings (`pq::conn::defer_warnings`): they are
//! written with the init-time lines when the port answers (so they come before the command's
//! own output, as in Go, where they are printed while connecting) and dropped when it falls
//! back to the original, which prints its own. Each warning is printed exactly as often as
//! lib/pq prints it (once per connection that reads the file).

use std::io::IsTerminal;

/// Sets the init-time lines (`goslog::prelude`). Err (decline) when they would not be
/// reproduced: with stdout on a terminal databricks-sql-go switches to zerolog's colour
/// `ConsoleWriter`.
pub fn init() -> Result<(), String> {
    drivers_postgres_rs::pq::conn::defer_warnings();
    let v = std::env::var_os("DATABRICKS_LOG_LEVEL");
    let bytes = v.as_ref().map(|v| v.as_encoded_bytes());
    if bytes.is_none_or(|b| b.is_empty()) {
        goslog::prelude::discard();
        return Ok(());
    }
    let time = (gcpauth::internallog::default_time())();
    let lines = drivers_databricks_rs::zlog::init_lines(bytes, &time);
    if !lines.is_empty() {
        if std::io::stdout().is_terminal() {
            return Err(
                "DATABRICKS_LOG_LEVEL with stdout on a terminal (zerolog ConsoleWriter)".into(),
            );
        }
        if !gcpauth::internallog::local_zone_supported() {
            return Err("DATABRICKS_LOG_LEVEL with a local time zone the port cannot read".into());
        }
    }
    // Go writes them during package init, before anything else: with fd 2 a broken pipe it
    // dies of SIGPIPE here; any other outcome of that write is the same when they are written
    // later.
    if !lines.is_empty() {
        gostdio::probe(gostdio::Stream::Stderr);
    }
    goslog::prelude::set(lines);
    Ok(())
}

/// Writes the pending init-time lines (before the command's own stderr and stdout).
pub fn flush() {
    goslog::prelude::flush();
    let warnings = drivers_postgres_rs::pq::conn::take_warnings();
    if !warnings.is_empty() {
        gostdio::print(gostdio::Stream::Stderr, warnings.concat().as_bytes());
    }
}

/// Drops them (the command falls back to the original, which writes its own).
pub fn discard() {
    goslog::prelude::discard();
    let _ = drivers_postgres_rs::pq::conn::take_warnings();
}
