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
    if datasource_rs::gobytes::has_escapes(bin) {
        return run_bytes_path(&datasource_rs::gobytes::unescape(bin), &env);
    }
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

/// [`analyze`] for a driver found in a `PATH` directory whose name is not UTF-8: Go's
/// `exec.Command(bin)` with the path's bytes (argv `[bin]`, stdin `/dev/null`, stdout
/// captured, stderr inherited), errors with those bytes (`fork/exec <bin>: <errno>`).
fn run_bytes_path(bin: &[u8], env: &[goexec::EnvEntry]) -> Result<Schema, Fail> {
    let argv = vec![bin.to_vec()];
    let spec = goexec::Spec {
        path: bin,
        argv: &argv,
        env,
        stdin: goexec::Stdin::Null,
        stdout: goexec::Stdout::Capture,
        stderr: goexec::Stderr::Inherit,
        timeout: None,
    };
    let fail = |m: Vec<u8>| {
        godiag::debug::raised(&String::from_utf8_lossy(&m));
        match String::from_utf8(m) {
            Ok(t) => Fail::Go(t),
            Err(e) => Fail::GoBytes(e.into_bytes()),
        }
    };
    match goexec::run_spec(&spec) {
        Ok(f) => match f.wait_error() {
            Some(t) => Err(fail(t.into_bytes())),
            None => Ok(datasource_rs::decode_ext_driver_output(&f.stdout)?),
        },
        Err(goexec::StartError::Errno(n)) => {
            let t = gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"));
            Err(fail(
                [b"fork/exec ".as_slice(), bin, b": ", t.as_bytes()].concat(),
            ))
        }
        // goexec reports every failure on the platforms tbls is built for as Go's text.
        Err(goexec::StartError::Go(t) | goexec::StartError::Unsupported(t)) => {
            Err(fail(t.into_bytes()))
        }
    }
}
