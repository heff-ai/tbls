//! What spf13/cobra v1.10.2 and spf13/pflag v1.0.9 do for tbls' command tree (`cmd/*.go`):
//! command routing, flag parsing and its errors, help and usage texts, argument checks,
//! `tbls version`, `tbls completion bash|zsh|fish|powershell` (and `-o FILE`), the runtime
//! completion protocol (`tbls __complete ...`, [`complete`]), and the root
//! command (`cmd/root.go`): usage, `-h`, `--when`, unknown commands and flags, and external
//! `tbls-<name>` subcommands.
//!
//! [`answer`] covers a whole command line. For `doc`, `out`, `ls`, `lint`, `diff` and
//! `coverage` it parses the flags exactly as pflag does and hands back [`Outcome::Run`]; the
//! caller runs the command's `RunE` (cmd-rs). Anything not reproduced is an
//! [`Outcome::Decline`]: run the Go original instead.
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
    /// Not reproduced: run the Go original with the same arguments.
    Decline(String),
}

/// `getSchemaFromJSONorDSN(cfg)` (`cmd/cmd.go`) for the external-subcommand path, which
/// passes the schema in `TBLS_SCHEMA`. `Error::Go` becomes tbls' warning;
/// `Error::Unsupported` declines the command line.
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

/// A loader for `json://` DSNs and a `schema.json` in the document directory only; every other
/// data source declines (cmd-rs passes its own loader with the drivers).
pub struct JsonOnlyLoader;

impl SchemaLoader for JsonOnlyLoader {
    fn load(&mut self, c: &mut config_rs::Config) -> Result<schema_rs::Schema, schema_rs::Error> {
        let path = c.schema_file_path();
        if !path.is_empty() && std::fs::metadata(&path).is_ok() {
            let mut s = datasource_rs::analyze_json_string_or_file(&path).map_err(ds_err)?;
            c.filter_tables(&mut s)?;
            return Ok(s);
        }
        if c.dsn.tls.is_some() || !c.dsn.headers.is_empty() {
            return Err(schema_rs::Error::Unsupported(
                "dsn.tls and dsn.headers".into(),
            ));
        }
        let dsn = datasource_rs::Dsn::new(c.dsn.url.clone());
        let mut s = match datasource_rs::analyze(&dsn).map_err(ds_err)? {
            datasource_rs::Analysis::Schema(json) => *json,
            _ => {
                return Err(schema_rs::Error::Unsupported(
                    "only json:// data sources in cobra-rs' own loader".into(),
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
    pub path: Option<String>,
    pub debug: Option<String>,
    pub godebug: Option<String>,
    pub tmpdir: Option<String>,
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
            godebug: get("GODEBUG"),
            tmpdir: get("TMPDIR"),
            complete: complete::CompleteEnv::from_process(),
        }
    }

    /// `printError` adds Go stack traces when `DEBUG` parses as true.
    pub fn debug(&self) -> bool {
        self.debug
            .as_deref()
            .is_some_and(|v| gostr::parse_bool(v) == Ok(true))
    }
}

/// `tbls` with `argv` (`argv[0]` is the program, as in `std::env::args()`): what cobra and
/// tbls' root command do. Non-UTF-8 arguments must be declined by the caller.
pub fn answer(argv: &[String], env: &Env, loader: &mut dyn SchemaLoader) -> Outcome {
    cli::execute(argv, env, loader)
}

/// For a command line whose subcommand cmd-rs's own flag parser declined: cobra's answer if
/// it is a flag or argument error or help (exit code and text exact), else `None`.
pub fn flag_error(argv: &[String], env: &Env) -> Option<Done> {
    cli::subcommand_done(argv, env)
}
