//! External database drivers (README "External database driver", ADR-011 exception 2): the
//! run and decode half of `datasource.AnalyzeWithExtDriver`, after `datasource-rs` found
//! `tbls-driver-<scheme>` on `PATH` ([`datasource_rs::Analysis::ExtDriver`]).
//!
//! The driver runs as Go runs it (`crates/goexec`): argv `[bin]`, Go's `os.Environ()` with the
//! `os.Setenv` calls earlier data sources made, plus `TBLS_DSN=<url>`; stdin `/dev/null`,
//! stdout captured, stderr inherited. Its stdout is decoded like `json.NewDecoder(buf).Decode`
//! and repaired (`schema-rs`).

use schema_rs::Schema;

use crate::answer::Fail;

/// Runs `bin` for `url`. `setenv` holds the process-wide `os.Setenv` calls of earlier data
/// sources (the overlay `source.rs` keeps), in call order. In an escaped run (`escaped`) the
/// URL's escapes are Go's bytes (`config_rs::argbytes`).
pub fn analyze(
    bin: &str,
    url: &str,
    setenv: &[(String, String)],
    escaped: bool,
) -> Result<Schema, Fail> {
    let mut env = goexec::go_environ(&goexec::startup_environ(), setenv);
    let url = if escaped {
        config_rs::argbytes::unescape(url)
    } else {
        url.as_bytes().to_vec()
    };
    env.push([b"TBLS_DSN=".as_slice(), &url].concat());
    // The driver writes to fd 2 itself: what Go's package init functions wrote
    // (DATABRICKS_LOG_LEVEL) must be on stderr before it.
    crate::golog::flush();
    match goexec::run_capture_stdout(bin, &env) {
        Ok(stdout) => Ok(datasource_rs::decode_ext_driver_output(&stdout)?),
        Err(goexec::Error::Go(m)) => {
            godiag::debug::raised(&m);
            Err(Fail::Go(m))
        }
        // goexec reports every failure on the platforms tbls is built for as Go's text.
        Err(goexec::Error::Unsupported(r)) => Err(Fail::Go(r)),
    }
}
