//! `rootCmd.Execute()` for tbls (cobra v1.10.2 `ExecuteC`, `Find`, `execute`) and the root
//! command's `RunE` (`cmd/root.go`).

use crate::complete::{self, SHELL_COMP_NO_DESC_REQUEST_CMD, SHELL_COMP_REQUEST_CMD};
use crate::completion::{Shell, generate};
use crate::external::{self, External};
use crate::gopath;
use crate::gostr::{quote, quote_bytes};
use crate::help::{help, usage_string};
use crate::model::{
    ArgsRule, Command, NAME, ROOT, SUBCOMMANDS, VERSION, command_path, flags_with_help,
};
use crate::pflag::{self, Parsed};
use crate::{Done, Env, Outcome, SchemaLoader};

/// The `cmdutil/` port (`rust/cmdutil-rs/src/port.rs`), compiled here rather than linked
/// through the cmdutil-rs bridge crate.
#[path = "../../cmdutil-rs/src/port.rs"]
#[allow(dead_code)]
mod cmdutil;

use cmdutil::{pick, when_outcome_bytes};

/// Root's flags have no `NoOptDefVal` at `Find` time (its help flag is added later), so
/// every `--name` without `=` and every two-character `-x` is taken to have a value.
fn root_value_flag(s: &[u8]) -> bool {
    let has_eq = s.contains(&b'=');
    (s.starts_with(b"--") && !has_eq) || (s.starts_with(b"-") && !has_eq && s.len() == 2)
}

/// `stripFlags(args, root)` (Go strings: words are compared as bytes).
pub(crate) fn strip_flags<S: AsRef<[u8]>>(args: &[S]) -> Vec<&S> {
    let mut commands = Vec::new();
    let mut rest = args;
    while let Some((s, r)) = rest.split_first() {
        rest = r;
        let b = s.as_ref();
        if b == b"--" {
            break;
        }
        if root_value_flag(b) {
            if rest.len() <= 1 {
                break;
            }
            rest = &rest[1..];
            continue;
        }
        if !b.is_empty() && b[0] != b'-' {
            commands.push(s);
        }
    }
    commands
}

/// `root.argsMinusFirstX(args, x)`.
pub(crate) fn args_minus_first_x<S: AsRef<[u8]> + Clone>(args: &[S], x: &[u8]) -> Vec<S> {
    let mut pos = 0;
    while pos < args.len() {
        let s = args[pos].as_ref();
        if s == b"--" {
            break;
        }
        if root_value_flag(s) {
            pos += 2;
            continue;
        }
        if !s.starts_with(b"-") && s == x {
            let mut ret = args[..pos].to_vec();
            ret.extend_from_slice(&args[pos + 1..]);
            return ret;
        }
        pos += 1;
    }
    args.to_vec()
}

/// What `Find` resolved.
enum Found<S> {
    Root(Vec<S>),
    Sub(Command, Vec<S>),
    /// The hidden `__complete` / `__completeNoDesc` command: the word that named it and its
    /// arguments.
    Complete(String, Vec<S>),
}

/// `root.Find(args)` (it never fails for tbls: root has `Args`, the others no subcommands).
fn find<S: AsRef<[u8]> + Clone>(args: &[S]) -> Found<S> {
    let words = strip_flags(args);
    let Some(next) = words.first().map(|w| w.as_ref()) else {
        return Found::Root(args.to_vec());
    };
    if next == SHELL_COMP_REQUEST_CMD.as_bytes()
        || next == SHELL_COMP_NO_DESC_REQUEST_CMD.as_bytes()
    {
        let name = String::from_utf8_lossy(next).into_owned();
        return Found::Complete(name, args_minus_first_x(args, next));
    }
    match SUBCOMMANDS.iter().find(|c| c.name.as_bytes() == next) {
        Some(c) => Found::Sub(*c, args_minus_first_x(args, next)),
        None => Found::Root(args.to_vec()),
    }
}

fn stdout(text: impl Into<Vec<u8>>, code: u8) -> Outcome {
    Outcome::Done(Done {
        stdout: text.into(),
        code,
        ..Done::default()
    })
}

/// `printError(err)` then `os.Exit(1)`: the message on stdout. With `DEBUG` on, Go appends
/// Go stack frames; the Rust tbls prints the same line, then a Rust-native diagnostic on
/// stderr (ADR-025, `godiag::debug`).
pub(crate) fn print_error(env: &Env, message: &str) -> Outcome {
    print_error_bytes(env, message.as_bytes())
}

/// [`print_error`] of a message that holds a Go string's bytes.
pub(crate) fn print_error_bytes(env: &Env, message: &[u8]) -> Outcome {
    let mut text = message.to_vec();
    text.push(b'\n');
    Outcome::Done(Done {
        stdout: text,
        stderr: debug_report(env, message),
        code: 1,
        // The diagnostic follows the error line.
        stdout_first: true,
        ..Done::default()
    })
}

/// The `DEBUG` diagnostic for an error `message` printed by `printError` (empty without
/// `DEBUG`). `env.debug()` is the process's `DEBUG` as cobra-rs read it.
pub(crate) fn debug_report(env: &Env, message: &[u8]) -> Vec<u8> {
    if env.debug() {
        godiag::debug::diagnostic(message)
    } else {
        Vec::new()
    }
}

/// The text of a Go string in this run: UTF-8 as it is, escapes in an escaped run
/// (`config_rs::argbytes`; the caller checked that it holds no escape character already).
pub(crate) fn text(b: &[u8], escaped: bool) -> String {
    if escaped {
        config_rs::argbytes::escape(b).unwrap_or_else(|| String::from_utf8_lossy(b).into_owned())
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

/// The Go bytes of a text of this run ([`text`] the other way).
pub(crate) fn bytes(s: &str, escaped: bool) -> Vec<u8> {
    if escaped {
        config_rs::argbytes::unescape(s)
    } else {
        s.as_bytes().to_vec()
    }
}

pub fn execute(argv: &[String], env: &Env, loader: &mut dyn SchemaLoader) -> Outcome {
    let words: Vec<Vec<u8>> = argv.iter().map(|a| a.as_bytes().to_vec()).collect();
    execute_words(&words, false, env, loader)
}

/// [`execute`] of Go strings. With `escaped` (some word is not UTF-8, none holds an escape
/// character), the values handed on hold escapes (`config_rs::argbytes`).
pub fn execute_words(
    argv: &[Vec<u8>],
    escaped: bool,
    env: &Env,
    loader: &mut dyn SchemaLoader,
) -> Outcome {
    // cobra reads os.Args[1:] unless the program is named `cobra.test`.
    let Some((program, args)) = argv.split_first() else {
        // An empty argv (execve with argc 0; Linux 5.18+ passes `[""]` instead, so this is
        // other systems): `filepath.Base(os.Args[0])` in cobra's ExecuteC panics. Go's first
        // line and exit 2 (ADR-024, recorded with godiag::crash; the front door prints it).
        return Outcome::Internal(godiag::crash::index_out_of_range(0, 0));
    };
    // filepath.Base(os.Args[0]) == "cobra.test": c.args (nil) is used, i.e. no arguments.
    let is_sep = |c: &u8| *c == b'/' || (cfg!(windows) && *c == b'\\');
    let base = program
        .split(is_sep)
        .rfind(|p| !p.is_empty())
        .unwrap_or_default();
    let args: &[Vec<u8>] = if base == b"cobra.test" { &[] } else { args };
    match find(args) {
        Found::Complete(name, args) => {
            // In an escaped run the words hold escapes (`config_rs::argbytes`); the
            // completion compares and prints Go's bytes.
            let args: Vec<String> = args.iter().map(|a| text(a, escaped)).collect();
            complete_run(&name, &args, escaped, env)
        }
        Found::Root(args) => root_run(&args, escaped, env, loader),
        Found::Sub(cmd, args) => execute_sub(&cmd, &args, escaped, env),
    }
}

/// [`crate::flag_error`]: only a subcommand's own answer (flag error, help, argument check).
pub fn subcommand_done(argv: &[String], env: &Env) -> Option<Done> {
    let (program, args) = argv.split_first()?;
    if program.rsplit('/').next() == Some("cobra.test") {
        return None;
    }
    let args: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
    match find(&args) {
        Found::Sub(cmd, args) => match check_sub(&cmd, &args, false, env) {
            Err(Outcome::Done(d)) => Some(d),
            _ => None,
        },
        _ => None,
    }
}

/// `cmd.execute(args)` for a subcommand, up to its `RunE`.
fn execute_sub(cmd: &Command, args: &[Vec<u8>], escaped: bool, env: &Env) -> Outcome {
    let parsed = match check_sub(cmd, args, escaped, env) {
        Ok(p) => p,
        Err(outcome) => return outcome,
    };
    match cmd.name {
        "version" => stdout(format!("{VERSION}\n"), 0),
        "help" => help_run(&parsed),
        "completion" => completion_run(&parsed, env),
        name => Outcome::Run(crate::Run {
            command: SUBCOMMANDS
                .iter()
                .find(|c| c.name == name)
                .map_or("", |c| c.name),
            parsed,
        }),
    }
}

/// `execute` before `RunE`: flag parsing, the help flag, then `ValidateArgs`.
fn check_sub(cmd: &Command, args: &[Vec<u8>], escaped: bool, env: &Env) -> Result<Parsed, Outcome> {
    let words: Vec<&[u8]> = args.iter().map(|a| a.as_slice()).collect();
    let parsed = match pflag::parse_bytes(&flags_with_help(cmd), &words, escaped) {
        Ok(p) => p,
        Err(e) => return Err(print_error_bytes(env, &e)),
    };
    if parsed.bool("help") {
        return Err(stdout(help(cmd), 0));
    }
    // ValidateArgs
    match cmd.args {
        ArgsRule::Arbitrary => {}
        ArgsRule::Maximum(n) => {
            if parsed.args.len() > n {
                return Err(print_error(
                    env,
                    &format!("accepts at most {n} arg(s), received {}", parsed.args.len()),
                ));
            }
        }
        ArgsRule::Completion => {
            if parsed.args.len() != 1 {
                return Err(print_error(
                    env,
                    &format!("accepts 1 arg, received {}", parsed.args.len()),
                ));
            }
            // cobra.OnlyValidArgs; completion has no subcommands, so no suggestions.
            for a in &parsed.args {
                if !cmd.valid_args.contains(&a.as_str()) {
                    return Err(print_error(
                        env,
                        &format!(
                            "invalid argument {} for {}",
                            quote_bytes(&parsed.bytes(a)),
                            quote(&command_path(cmd))
                        ),
                    ));
                }
            }
        }
    }
    Ok(parsed)
}

/// The help command's `Run`: `Find(args)` from the root, then that command's help.
fn help_run(parsed: &Parsed) -> Outcome {
    let words: Vec<Vec<u8>> = parsed.args.iter().map(|a| parsed.bytes(a)).collect();
    let cmd = match find(&words) {
        Found::Root(_) => ROOT,
        Found::Sub(c, _) => c,
        // `__complete` only exists while it is being called: here `Find` stops at the root.
        Found::Complete(..) => ROOT,
    };
    stdout(help(&cmd), 0)
}

/// The `__complete` command: `MinimumNArgs(1)`, then its `Run`. What it prints on stderr
/// before the completions (`CompErrorln`) is written here; the returned [`Done`] carries the
/// completions and then the directive line's stderr text (`stdout_first`), in cobra's order.
fn complete_run(name: &str, args: &[String], escaped: bool, env: &Env) -> Outcome {
    if args.is_empty() {
        return print_error(env, "requires at least 1 arg(s), only received 0");
    }
    match complete::complete(name, args, escaped, env, &env.complete) {
        complete::Answer::Done(d) => Outcome::Done(d),
        complete::Answer::Completed(c) => {
            // fmt.Fprint ignores write errors (EPIPE on fd 1 or 2 kills).
            if !c.before.is_empty() {
                goslog::prelude::flush();
                gostdio::print(gostdio::Stream::Stderr, &c.before);
            }
            Outcome::Done(Done {
                stdout: c.stdout,
                stderr: c.after,
                stdout_first: true,
                ..Done::default()
            })
        }
    }
}

/// `cmd/completion.go` `RunE`.
fn completion_run(parsed: &Parsed, env: &Env) -> Outcome {
    let shell = parsed
        .args
        .first()
        .and_then(|a| Shell::from_arg(a))
        .unwrap_or(Shell::Bash);
    let script = generate(shell);
    let out = parsed.string("out");
    if out.is_empty() {
        return Outcome::Done(Done {
            stdout: script.into_bytes(),
            stdout_checked: true,
            ..Done::default()
        });
    }
    let path = gopath::clean(&out);
    let escaped = parsed.escaped;
    let os = if escaped {
        config_rs::argbytes::os_path(&path)
    } else {
        std::path::PathBuf::from(&path)
    };
    match create_and_write(&os, script.as_bytes()) {
        Ok(()) => stdout(Vec::new(), 0),
        // errors.WithStack(*PathError): "open <path>: <errno text>".
        Err(CreateError::Open(e)) => match gosys::oserror::path_error_any("open", &path, &e) {
            Ok(text) | Err(text) => print_error_bytes(env, &bytes(&text, escaped)),
        },
        // The generator's `buf.WriteTo(f)` error (a partial write before it stays in the
        // file): errors.WithStack(*PathError), "write <path>: <errno text>".
        Err(CreateError::Write(e)) => match gosys::oserror::path_error_any("write", &path, &e) {
            Ok(text) | Err(text) => print_error_bytes(env, &bytes(&text, escaped)),
        },
        // The deferred `o.Close()` failing (cmd/completion.go:74-78): `fmt.Fprintf(os.Stderr,
        // "%s\n", err)` and `os.Exit(1)`, after the script was written.
        Err(CreateError::Close(e)) => {
            let (Ok(text) | Err(text)) = gosys::oserror::path_error_any("close", &path, &e);
            let mut line = bytes(&text, escaped);
            line.push(b'\n');
            Outcome::Done(Done {
                stdout: Vec::new(),
                stderr: line,
                code: 1,
                ..Done::default()
            })
        }
    }
}

enum CreateError {
    Open(std::io::Error),
    Write(std::io::Error),
    Close(std::io::Error),
}

/// `os.Create(path)` (O_RDWR|O_CREATE|O_TRUNC, 0666) and the generator's write.
fn create_and_write(path: &std::path::Path, bytes: &[u8]) -> Result<(), CreateError> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o666);
    let mut f = opts.open(path).map_err(CreateError::Open)?;
    // EPIPE on `-o /dev/stdout` with a broken stdout is the write's error in Go.
    let written = gostdio::file_writes(|| f.write_all(bytes));
    // The deferred close runs after a write error too, and its failure exits first.
    gosys::osfile::close(f).map_err(CreateError::Close)?;
    written.map_err(CreateError::Write)
}

/// `rootCmd.RunE` (`cmd/root.go:118-197`); `args` are the raw words (DisableFlagParsing).
fn root_run(raw: &[Vec<u8>], escaped: bool, env: &Env, loader: &mut dyn SchemaLoader) -> Outcome {
    // PickOption compares whole words and ASCII prefixes and cuts at the first `=`: the same
    // on escaped texts as on Go's bytes.
    let args: Vec<String> = raw.iter().map(|a| text(a, escaped)).collect();
    let (config_path, args) = pick(&args, &["-c".to_string(), "--config".to_string()]);
    let (when, args) = pick(&args, &["--when".to_string()]);
    let (dsn, args) = pick(&args, &["--dsn".to_string()]);
    // Go's bytes of the expression (an escaped run's may not be UTF-8).
    match when_outcome_bytes(&bytes(&when, escaped)) {
        tbls_expr::BytesOutcome::Bool(true) => {}
        tbls_expr::BytesOutcome::Bool(false) => return stdout(Vec::new(), 0),
        tbls_expr::BytesOutcome::Error(m) => return print_error_bytes(env, &m),
        // A Go panic recorded with godiag::crash: the front door prints it (ADR-024).
        tbls_expr::BytesOutcome::Crash(r) => return Outcome::Internal(r),
    }
    let Some(sub_cmd) = args.first() else {
        // cmd.Println(cmd.UsageString()): usage and an extra newline on stderr.
        let mut text = usage_string(&ROOT);
        text.push('\n');
        return Outcome::Done(Done {
            stdout: Vec::new(),
            stderr: text.into_bytes(),
            code: 0,
            ..Done::default()
        });
    };
    if sub_cmd == "-h" || sub_cmd == "--help" {
        return stdout(help(&ROOT), 0);
    }
    let sub = bytes(sub_cmd, escaped);
    let file = [NAME.as_bytes(), b"-", &sub].concat();
    let Some(bin) = external::look_path(&file, env) else {
        if sub.starts_with(b"-") {
            return Outcome::Done(Done {
                stdout: help(&ROOT).into_bytes(),
                stderr: [b"Error: unknown flag: '".as_slice(), &sub, b"'\n"].concat(),
                code: 1,
                ..Done::default()
            });
        }
        return Outcome::Done(Done {
            stdout: Vec::new(),
            stderr: [
                b"Error: unknown command \"".as_slice(),
                &sub,
                format!("\" for \"{NAME}\"\nRun '{NAME} --help' for usage.\n").as_bytes(),
            ]
            .concat(),
            code: 1,
            ..Done::default()
        });
    };
    let rest: Vec<Vec<u8>> = args[1..].iter().map(|a| bytes(a, escaped)).collect();
    match External::prepare(bin, &rest, &config_path, &dsn, escaped, env, loader) {
        Ok(ext) => Outcome::External(ext),
        Err(outcome) => outcome,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(words: &[&str]) -> Vec<Vec<u8>> {
        words.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn routing() {
        assert!(
            matches!(find(&v(&["-c", "x", "doc"])), Found::Sub(c, a) if c.name == "doc" && a == v(&["-c", "x"]))
        );
        assert!(matches!(find(&v(&["-f", "doc"])), Found::Root(_)));
        assert!(matches!(find(&v(&["-t", "svg", "doc"])), Found::Sub(c, _) if c.name == "doc"));
        assert!(matches!(find(&v(&["--", "doc"])), Found::Root(_)));
        assert!(matches!(find(&v(&["x", "doc"])), Found::Root(_)));
        assert!(matches!(find(&v(&["DOC"])), Found::Root(_)));
    }

    #[test]
    fn escaped_root_and_subcommand_answers() {
        let env = Env {
            path: Some("/nonexistent".into()),
            ..Env::default()
        };
        let run = |w: &[&[u8]]| {
            let words: Vec<Vec<u8>> = w.iter().map(|b| b.to_vec()).collect();
            match execute_words(&words, true, &env, &mut crate::JsonOnlyLoader) {
                Outcome::Done(d) => d,
                other => panic!("{other:?}"),
            }
        };
        let d = run(&[b"tbls", b"x\xffy"]);
        assert_eq!(
            d.stderr,
            b"Error: unknown command \"x\xffy\" for \"tbls\"\nRun 'tbls --help' for usage.\n"
        );
        assert_eq!(d.code, 1);
        let d = run(&[b"tbls", b"-\x80"]);
        assert_eq!(d.stderr, b"Error: unknown flag: '-\x80'\n");
        let d = run(&[b"tbls", b"completion", b"\xfe"]);
        assert_eq!(
            d.stdout,
            b"invalid argument \"\\xfe\" for \"tbls completion\"\n"
        );
        let d = run(&[b"tbls", b"version", b"\xff"]);
        assert_eq!(d.stdout, format!("{VERSION}\n").into_bytes());
        // A command that runs hands its values on escaped.
        let words: Vec<Vec<u8>> = [b"tbls".as_slice(), b"out", b"-o", b"o\xff"]
            .iter()
            .map(|b| b.to_vec())
            .collect();
        match execute_words(&words, true, &env, &mut crate::JsonOnlyLoader) {
            Outcome::Run(r) => {
                assert_eq!(r.command, "out");
                assert_eq!(r.parsed.bytes(&r.parsed.string("out")), b"o\xff");
            }
            other => panic!("{other:?}"),
        }
    }
}
