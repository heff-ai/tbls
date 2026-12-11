//! What a command returns to the front door: an answer the original would give, or a decline
//! that sends the command line to the original.

/// A command the port answered: what the original prints on stdout and its exit code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Done {
    pub stdout: Vec<u8>,
    /// Printed on stderr after stdout: the `DEBUG=1` diagnostic (ADR-025).
    pub stderr: Vec<u8>,
    pub code: u8,
    /// Go checks the stdout write: a failed write is the command's error (`printError` prints
    /// it on stdout, exit 1). `out` to stdout in every format but `yaml` and `config`, and
    /// `coverage -t json`; everything else prints with `fmt.Print*`/tablewriter and ignores
    /// write errors.
    pub stdout_checked: bool,
}

/// Why a command did not finish in Rust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// The original fails with this error: `printError` prints it on stdout, exit 1.
    Go(String),
    /// [`Fail::Go`] whose message holds Go string bytes that are not UTF-8 (an argument of
    /// an escaped run, `config_rs::argbytes`).
    GoBytes(Vec<u8>),
    /// The port does not reproduce this case: run the original instead.
    Decline(String),
}

pub type Answer = Result<Done, Fail>;

impl Done {
    pub fn ok(stdout: Vec<u8>) -> Self {
        Done {
            stdout,
            ..Done::default()
        }
    }
}

/// An error result as `cmd.Execute` prints it (`printError`: `fmt.Println(err)`). With
/// `DEBUG` on, Go adds `k1LoW/errors` stack frames; the Rust tbls prints the same line and a
/// Rust-native diagnostic on stderr instead (ADR-025, [`godiag::debug`]).
pub fn finish(result: Result<Done, Fail>) -> Answer {
    let message = match result {
        Err(Fail::Go(message)) => message.into_bytes(),
        Err(Fail::GoBytes(message)) => message,
        other => return other,
    };
    Ok(print_error(Vec::new(), &message, false))
}

/// `printError(err)` after `stdout` (what the command printed before failing): the message
/// and a newline on stdout, exit 1, and with `DEBUG` on the diagnostic on stderr.
pub fn print_error(mut stdout: Vec<u8>, message: &[u8], stdout_checked: bool) -> Done {
    stdout.extend_from_slice(message);
    stdout.push(b'\n');
    Done {
        stdout,
        stderr: godiag::debug::report(message),
        code: 1,
        stdout_checked,
    }
}

impl From<schema_rs::Error> for Fail {
    fn from(e: schema_rs::Error) -> Self {
        match e {
            schema_rs::Error::Go(m) => go_fail(m),
            schema_rs::Error::Unsupported(r) => Fail::Decline(r),
        }
    }
}

/// A Go error text. ADR-018: a database's text that is not UTF-8 is carried as escapes
/// (`schema_rs::gostr`), so a message holding them is Go's bytes.
fn go_fail(m: String) -> Fail {
    godiag::debug::raised(&m);
    if schema_rs::gostr::go_bytes_allowed() && schema_rs::gostr::has_escapes(&m) {
        return Fail::GoBytes(schema_rs::gostr::unescape(&m).into_owned());
    }
    Fail::Go(m)
}

impl From<datasource_rs::Error> for Fail {
    fn from(e: datasource_rs::Error) -> Self {
        match e {
            datasource_rs::Error::Go(m) => go_fail(m),
            datasource_rs::Error::Unsupported(r) => Fail::Decline(r),
        }
    }
}

/// `printError` adds Go stack traces when `DEBUG` parses as true (`strconv.ParseBool`).
pub fn debug() -> bool {
    godiag::debug::enabled()
}

pub fn decline<T>(reason: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Decline(reason.into()))
}
