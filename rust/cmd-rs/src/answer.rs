//! What a command returns to the front door: an answer the original would give, or a decline
//! that sends the command line to the original.

/// A command the port answered: what the original prints on stdout and its exit code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Done {
    pub stdout: Vec<u8>,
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

/// An error result as `cmd.Execute` prints it (`printError`: `fmt.Println(err)`), unless
/// `DEBUG` asks for Go stack traces, which the port cannot write.
pub fn finish(result: Result<Done, Fail>) -> Answer {
    let message = match result {
        Err(Fail::Go(message)) => message.into_bytes(),
        Err(Fail::GoBytes(message)) => message,
        other => return other,
    };
    if debug() {
        return Err(Fail::Decline("DEBUG stack traces".into()));
    }
    let mut stdout = message;
    stdout.push(b'\n');
    Ok(Done {
        stdout,
        code: 1,
        ..Done::default()
    })
}

impl From<schema_rs::Error> for Fail {
    fn from(e: schema_rs::Error) -> Self {
        match e {
            schema_rs::Error::Go(m) => Fail::Go(m),
            schema_rs::Error::Unsupported(r) => Fail::Decline(r),
        }
    }
}

impl From<datasource_rs::Error> for Fail {
    fn from(e: datasource_rs::Error) -> Self {
        match e {
            datasource_rs::Error::Go(m) => Fail::Go(m),
            datasource_rs::Error::Unsupported(r) => Fail::Decline(r),
        }
    }
}

/// `printError` adds Go stack traces when `DEBUG` parses as true (`strconv.ParseBool`).
pub fn debug() -> bool {
    std::env::var("DEBUG")
        .is_ok_and(|v| matches!(v.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"))
}

pub fn decline<T>(reason: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Decline(reason.into()))
}
