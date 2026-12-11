//! `rootCmd.Execute()` for tbls (cobra v1.10.2 `ExecuteC`, `Find`, `execute`) and the root
//! command's `RunE` (`cmd/root.go`).

use crate::complete::{self, SHELL_COMP_NO_DESC_REQUEST_CMD, SHELL_COMP_REQUEST_CMD};
use crate::completion::{Shell, generate};
use crate::external::{self, External};
use crate::gopath;
use crate::gostr::quote;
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

use cmdutil::{Outcome as WhenOutcome, pick, when_outcome};

/// Root's flags have no `NoOptDefVal` at `Find` time (its help flag is added later), so
/// every `--name` without `=` and every two-character `-x` is taken to have a value.
fn root_value_flag(s: &str) -> bool {
    (s.starts_with("--") && !s.contains('='))
        || (s.starts_with('-') && !s.contains('=') && s.len() == 2)
}

/// `stripFlags(args, root)`.
pub(crate) fn strip_flags(args: &[String]) -> Vec<&str> {
    let mut commands = Vec::new();
    let mut rest = args;
    while let Some((s, r)) = rest.split_first() {
        rest = r;
        if s == "--" {
            break;
        }
        if root_value_flag(s) {
            if rest.len() <= 1 {
                break;
            }
            rest = &rest[1..];
            continue;
        }
        if !s.is_empty() && !s.starts_with('-') {
            commands.push(s.as_str());
        }
    }
    commands
}

/// `root.argsMinusFirstX(args, x)`.
pub(crate) fn args_minus_first_x(args: &[String], x: &str) -> Vec<String> {
    let mut pos = 0;
    while pos < args.len() {
        let s = &args[pos];
        if s == "--" {
            break;
        }
        if root_value_flag(s) {
            pos += 2;
            continue;
        }
        if !s.starts_with('-') && s == x {
            let mut ret = args[..pos].to_vec();
            ret.extend_from_slice(&args[pos + 1..]);
            return ret;
        }
        pos += 1;
    }
    args.to_vec()
}

/// What `Find` resolved.
enum Found {
    Root(Vec<String>),
    Sub(Command, Vec<String>),
    /// The hidden `__complete` / `__completeNoDesc` command: the word that named it and its
    /// arguments.
    Complete(String, Vec<String>),
}

/// `root.Find(args)` (it never fails for tbls: root has `Args`, the others no subcommands).
fn find(args: &[String]) -> Found {
    let words = strip_flags(args);
    let Some(next) = words.first() else {
        return Found::Root(args.to_vec());
    };
    if *next == SHELL_COMP_REQUEST_CMD || *next == SHELL_COMP_NO_DESC_REQUEST_CMD {
        return Found::Complete(next.to_string(), args_minus_first_x(args, next));
    }
    match SUBCOMMANDS.iter().find(|c| c.name == *next) {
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

/// `printError(err)` then `os.Exit(1)`: the message on stdout, unless `DEBUG` asks for Go
/// stack traces, which are not reproduced.
pub(crate) fn print_error(env: &Env, message: &str) -> Outcome {
    if env.debug() {
        return Outcome::Decline("DEBUG asks printError for Go stack traces".into());
    }
    stdout(format!("{message}\n"), 1)
}

pub fn execute(argv: &[String], env: &Env, loader: &mut dyn SchemaLoader) -> Outcome {
    // cobra reads os.Args[1:] unless the program is named `cobra.test`.
    let Some((program, args)) = argv.split_first() else {
        return Outcome::Decline("no program name in argv".into());
    };
    if program.rsplit('/').next() == Some("cobra.test") {
        return Outcome::Decline("a binary named cobra.test ignores its arguments".into());
    }
    match find(args) {
        Found::Complete(name, args) => complete_run(&name, &args, env),
        Found::Root(args) => root_run(&args, env, loader),
        Found::Sub(cmd, args) => execute_sub(&cmd, &args, env),
    }
}

/// [`crate::flag_error`]: only a subcommand's own answer (flag error, help, argument check).
pub fn subcommand_done(argv: &[String], env: &Env) -> Option<Done> {
    let (program, args) = argv.split_first()?;
    if program.rsplit('/').next() == Some("cobra.test") {
        return None;
    }
    match find(args) {
        Found::Sub(cmd, args) => match check_sub(&cmd, &args, env) {
            Err(Outcome::Done(d)) => Some(d),
            _ => None,
        },
        _ => None,
    }
}

/// `cmd.execute(args)` for a subcommand, up to its `RunE`.
fn execute_sub(cmd: &Command, args: &[String], env: &Env) -> Outcome {
    let parsed = match check_sub(cmd, args, env) {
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
fn check_sub(cmd: &Command, args: &[String], env: &Env) -> Result<Parsed, Outcome> {
    let parsed = match pflag::parse(&flags_with_help(cmd), args) {
        Ok(p) => p,
        Err(e) => return Err(print_error(env, &e)),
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
                            quote(a),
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
    let cmd = match find(&parsed.args) {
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
fn complete_run(name: &str, args: &[String], env: &Env) -> Outcome {
    if args.is_empty() {
        return print_error(env, "requires at least 1 arg(s), only received 0");
    }
    match complete::complete(name, args, env, &env.complete) {
        complete::Answer::Decline(r) => Outcome::Decline(r),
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
    match create_and_write(&path, script.as_bytes()) {
        Ok(()) => stdout(Vec::new(), 0),
        // errors.WithStack(*PathError): "open <path>: <errno text>".
        Err(CreateError::Open(e)) => match gosys::oserror::path_error_any("open", &path, &e) {
            Ok(text) => print_error(env, &text),
            Err(_) => Outcome::Decline(format!("os.Create {path}: {e}")),
        },
        // The generator's `buf.WriteTo(f)` error (a partial write before it stays in the
        // file): errors.WithStack(*PathError), "write <path>: <errno text>".
        Err(CreateError::Write(e)) => match gosys::oserror::path_error_any("write", &path, &e) {
            Ok(text) => print_error(env, &text),
            Err(_) => Outcome::Decline(format!("write {path}: {e}")),
        },
    }
}

enum CreateError {
    Open(std::io::Error),
    Write(std::io::Error),
}

/// `os.Create(path)` (O_RDWR|O_CREATE|O_TRUNC, 0666) and the generator's write.
fn create_and_write(path: &str, bytes: &[u8]) -> Result<(), CreateError> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o666);
    let mut f = opts.open(path).map_err(CreateError::Open)?;
    f.write_all(bytes).map_err(CreateError::Write)
}

/// `rootCmd.RunE` (`cmd/root.go:118-197`); `args` are the raw words (DisableFlagParsing).
fn root_run(args: &[String], env: &Env, loader: &mut dyn SchemaLoader) -> Outcome {
    let (config_path, args) = pick(args, &["-c".to_string(), "--config".to_string()]);
    let (when, args) = pick(&args, &["--when".to_string()]);
    let (dsn, args) = pick(&args, &["--dsn".to_string()]);
    match when_outcome(&when) {
        WhenOutcome::Bool(true) => {}
        WhenOutcome::Bool(false) => return stdout(Vec::new(), 0),
        WhenOutcome::Error(m) => return print_error(env, &m),
        WhenOutcome::Unsupported(r) => return Outcome::Decline(r),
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
    let file = format!("{NAME}-{sub_cmd}");
    let Some(bin) = external::look_path(&file, env) else {
        if sub_cmd.starts_with('-') {
            return Outcome::Done(Done {
                stdout: help(&ROOT).into_bytes(),
                stderr: format!("Error: unknown flag: '{sub_cmd}'\n").into_bytes(),
                code: 1,
                ..Done::default()
            });
        }
        return Outcome::Done(Done {
            stdout: Vec::new(),
            stderr: format!(
                "Error: unknown command \"{sub_cmd}\" for \"{NAME}\"\nRun '{NAME} --help' for usage.\n"
            )
            .into_bytes(),
            code: 1,
            ..Done::default()
        });
    };
    match External::prepare(bin, &args[1..], &config_path, &dsn, env, loader) {
        Ok(ext) => Outcome::External(ext),
        Err(outcome) => outcome,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| s.to_string()).collect()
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
}
