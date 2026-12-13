//! What spf13/cobra v1.10.2 and spf13/pflag v1.0.9 do for tbls' command tree (`cmd/*.go`):
//! command routing, flag parsing and its errors, help and usage texts, argument checks,
//! `tbls version`, `tbls completion bash|zsh|fish|powershell` (and `-o FILE`), the runtime
//! completion protocol (`tbls __complete ...`, [`complete`]), and the root
//! command (`cmd/root.go`): usage, `-h`, `--when`, unknown commands and flags, and external
//! `tbls-<name>` subcommands.
//!
//! [`answer`] covers a whole command line. For `doc`, `out`, `ls`, `lint`, `diff` and
//! `coverage` it parses the flags exactly as pflag does and hands back [`Outcome::Run`]; the
//! caller runs the command's `RunE` (cmd-rs). [`Outcome::Internal`] is a recorded Go crash
//! (`godiag::crash`, ADR-024) or a port bug; there is no Go original to fall back to.
// On windows `PathBuf` makes `Outcome::External` larger than clippy's threshold; the
// variant is built once per run.
#![cfg_attr(windows, allow(clippy::result_large_err))]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod cli;
pub mod complete;
pub mod completion;
mod external;
mod gofmt;
pub mod gopath;
mod goprint;
pub mod gostr;
mod gosys;
pub mod help;
pub mod model;
pub mod pflag;

pub use external::External;
pub use pflag::{Parsed, Value};

/// A command line cobra and tbls answered: print `stderr` first, then `stdout` (the other way
/// round with `stdout_first`), and exit with `code`. Go ignores the write errors (`fmt.Fprint`,
/// cobra's `Print*`) except where `stdout_checked` says the stdout write is checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Done {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: u8,
    /// Go writes stdout before stderr (`__complete`: the completions, then `Completion ended
    /// with directive: ...`).
    pub stdout_first: bool,
    /// A failed stdout write fails the command: `tbls completion <shell>` returns the error of
    /// `GenBashCompletion` & co. (`errors.WithStack`), so tbls prints it with `printError` (on
    /// stdout) and exits 1.
    pub stdout_checked: bool,
}

/// A tbls subcommand cobra would run (`RunE`) with these parsed flags and arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// `doc`, `out`, `ls`, `lint`, `diff` or `coverage`.
    pub command: &'static str,
    pub parsed: Parsed,
}

#[derive(Debug)]
pub enum Outcome {
    /// The whole answer.
    Done(Done),
    /// Flags parsed, help and argument checks passed: run the command's `RunE`.
    Run(Run),
    /// An external `tbls-<name>` subcommand: call [`External::run`] and print its [`Done`].
    External(External),
    /// Stopped without an answer: Go's crash, recorded with `godiag::crash` (the front door
    /// prints Go's first panic line, exit 2), or else a port bug (the front door's internal
    /// error, exit 1).
    Internal(String),
}

/// `getSchemaFromJSONorDSN(cfg)` (`cmd/cmd.go`) for the external-subcommand path, which
/// passes the schema in `TBLS_SCHEMA`. `Error::Go` becomes tbls' warning;
/// `Error::Unsupported` (a recorded crash or a port bug) becomes [`Outcome::Internal`]. In an escaped run (`cfg.escaped()`,
/// `config_rs::argbytes`) every escape character in an `Error::Go` message must stand for an
/// argument or environment byte (it is printed as that byte): the escapes are
/// collision-free (`config_rs::argbytes`).
pub trait SchemaLoader {
    fn load(&mut self, cfg: &mut config_rs::Config) -> Result<schema_rs::Schema, schema_rs::Error>;
}

impl<F> SchemaLoader for F
where
    F: FnMut(&mut config_rs::Config) -> Result<schema_rs::Schema, schema_rs::Error>,
{
    fn load(&mut self, cfg: &mut config_rs::Config) -> Result<schema_rs::Schema, schema_rs::Error> {
        self(cfg)
    }
}

/// A loader for `json://` DSNs and a `schema.json` in the document directory only, for
/// cobra-rs' own tests and `cobra-rs-probe` (the tbls front door passes cmd-rs' loader with
/// every driver, so these limits are never met by tbls): other data sources are an error.
pub struct JsonOnlyLoader;

impl SchemaLoader for JsonOnlyLoader {
    fn load(&mut self, c: &mut config_rs::Config) -> Result<schema_rs::Schema, schema_rs::Error> {
        let path = c.schema_file_path();
        let os_path = |p: &str| {
            if c.escaped() {
                config_rs::argbytes::os_path(p)
            } else {
                std::path::PathBuf::from(p)
            }
        };
        if !path.is_empty() && std::fs::metadata(os_path(&path)).is_ok() {
            // AnalyzeJSONStringOrFile: JSON text, or the file at filepath.Clean(path).
            let b = if path.starts_with('{') {
                cli::bytes(&path, c.escaped())
            } else {
                let clean = ::gosys::filepath::clean(&path);
                datasource_rs::read_go_file_at(&clean, &os_path(&clean)).map_err(ds_err)?
            };
            let mut s = schema_rs::Schema::load_json(&b)?;
            c.filter_tables(&mut s)?;
            return Ok(s);
        }
        let only_json = || {
            schema_rs::Error::Go(format!(
                "cobra-rs JsonOnlyLoader reads only json:// data sources: {}",
                c.dsn.url
            ))
        };
        if c.dsn.tls.is_some() || !c.dsn.headers.is_empty() {
            return Err(only_json());
        }
        if let Some(p) = c.dsn.url.strip_prefix("json://") {
            let b = datasource_rs::read_go_file_at(p, &os_path(p)).map_err(ds_err)?;
            let mut s = schema_rs::Schema::load_json(&b)?;
            c.modify_schema(&mut s)?;
            return Ok(s);
        }
        let dsn = datasource_rs::Dsn::new(c.dsn.url.clone());
        let mut s = match datasource_rs::analyze(&dsn).map_err(ds_err)? {
            datasource_rs::Analysis::Schema(json) => *json,
            // A driver: not this test loader's (the probe reports the case as not covered).
            _ => {
                return Err(schema_rs::Error::Unsupported(
                    "cobra-rs JsonOnlyLoader runs no driver".into(),
                ));
            }
        };
        c.modify_schema(&mut s)?;
        Ok(s)
    }
}

fn ds_err(e: datasource_rs::Error) -> schema_rs::Error {
    match e {
        datasource_rs::Error::Go(m) => schema_rs::Error::Go(m),
        datasource_rs::Error::Unsupported(r) => schema_rs::Error::Unsupported(r),
    }
}

/// The environment variables cobra-rs reads itself (config loading and `--when` read the
/// process environment through config-rs and tbls-expr).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    /// `PATH`'s text (lossy where it is not UTF-8; see `path_os`).
    pub path: Option<String>,
    pub debug: Option<String>,
    /// `TMPDIR`'s text (lossy where it is not UTF-8; see `tmpdir_os`).
    pub tmpdir: Option<String>,
    /// `PATH` and `TMPDIR` as the OS holds them (Go reads their bytes); `None` falls back to
    /// the texts above.
    pub path_os: Option<std::ffi::OsString>,
    pub tmpdir_os: Option<std::ffi::OsString>,
    /// What `__complete` reads (`BASH_COMP_DEBUG_FILE`, `*_COMPLETION_DESCRIPTIONS`,
    /// `*_ACTIVE_HELP`).
    pub complete: complete::CompleteEnv,
}

impl Env {
    pub fn from_process() -> Env {
        let get = |k: &str| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned());
        Env {
            path: get("PATH"),
            debug: get("DEBUG"),
            tmpdir: get("TMPDIR"),
            path_os: std::env::var_os("PATH"),
            tmpdir_os: std::env::var_os("TMPDIR"),
            complete: complete::CompleteEnv::from_process(),
        }
    }

    /// `os.Getenv("PATH")`'s bytes.
    pub fn path_bytes(&self) -> Vec<u8> {
        match (&self.path_os, &self.path) {
            (Some(p), _) => os_bytes(p),
            (None, Some(p)) => p.as_bytes().to_vec(),
            (None, None) => Vec::new(),
        }
    }

    /// `os.Getenv("TMPDIR")`'s bytes, if set.
    pub fn tmpdir_bytes(&self) -> Option<Vec<u8>> {
        match (&self.tmpdir_os, &self.tmpdir) {
            (Some(p), _) => Some(os_bytes(p)),
            (None, p) => p.as_ref().map(|p| p.as_bytes().to_vec()),
        }
    }

    /// `printError` adds Go stack traces when `DEBUG` parses as true.
    pub fn debug(&self) -> bool {
        self.debug
            .as_deref()
            .is_some_and(|v| gostr::parse_bool(v) == Ok(true))
    }
}

/// The bytes of an OS string as Go sees them (Unix: the bytes; elsewhere its UTF-8, lossy).
fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        s.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().into_owned().into_bytes()
    }
}

/// `tbls` with `argv` (`argv[0]` is the program, as in `std::env::args()`): what cobra and
/// tbls' root command do. For arguments that may not be UTF-8, use [`answer_os`].
pub fn answer(argv: &[String], env: &Env, loader: &mut dyn SchemaLoader) -> Outcome {
    cli::execute(argv, env, loader)
}

/// [`answer`] for the process's arguments as the OS gives them. Go keeps argv as bytes (on
/// windows, the UTF-8 of the UTF-16 words, an unpaired surrogate as U+FFFD): when every
/// argument is UTF-8 this is [`answer`]; otherwise the command line runs as an escaped run
/// (`config_rs::argbytes`, collision-free): cobra's own answers (flag errors with `%q` of the
/// bytes, help, argument checks, unknown commands, `completion -o`, `__complete`) and
/// external `tbls-<name>` subcommands use Go's bytes, and [`Outcome::Run`] carries a
/// [`Parsed`] whose `escaped` is set. A run is also escaped when an argument holds a real
/// U+10FF80..U+10FFFF (it is carried byte by byte), or when `TBLS_DSN`, `TBLS_DOC_PATH` or
/// the working directory (`os.Getwd`) is not UTF-8 or holds such a character, so that
/// every Go string of the run shares one convention.
pub fn answer_os(argv: &[std::ffi::OsString], env: &Env, loader: &mut dyn SchemaLoader) -> Outcome {
    let needs =
        |b: &[u8]| std::str::from_utf8(b).is_err() || config_rs::argbytes::bytes_hold_escapes(b);
    let words: Vec<Vec<u8>> = argv.iter().map(|a| os_bytes(a)).collect();
    let escaped = words.iter().any(|w| needs(w))
        || ["TBLS_DSN", "TBLS_DOC_PATH"]
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| needs(&os_bytes(&v))))
        || ::gosys::filepath::getwd().is_ok_and(|d| needs(&d));
    if escaped {
        return cli::execute_words(&words, true, env, loader);
    }
    let texts: Vec<String> = words
        .into_iter()
        .map(|w| String::from_utf8(w).unwrap_or_default())
        .collect();
    answer(&texts, env, loader)
}

/// For a command line whose subcommand cmd-rs's own flag parser rejected: cobra's answer if
/// it is a flag or argument error or help (exit code and text exact), else `None`.
pub fn flag_error(argv: &[String], env: &Env) -> Option<Done> {
    cli::subcommand_done(argv, env)
}
