//! cobra v1.10.2's runtime completion protocol (`completions.go`: `initCompleteCmd`,
//! `getCompletions`, `checkIfFlagCompletion`, `getFlagNameCompletions`, `CompDebug`) for tbls'
//! command tree: what `tbls __complete <words...> <partial>` and `tbls __completeNoDesc ...`
//! print. The scripts `tbls completion bash|zsh|fish|powershell` writes call it on every Tab.
//!
//! tbls registers no flag completion functions, no flag annotations (file extensions,
//! directories, required flags), no hidden or deprecated flags and no command aliases; the
//! completion functions it has are the root's `ValidArgsFunction` (`genValidArgsFunc("tbls")`,
//! `cmd/root.go`: external `tbls-<name>` subcommands found on `PATH`, whose own
//! `__complete` it runs), cobra's help command's, and `completion`'s `ValidArgs`.

use std::ffi::OsString;
use std::io::Write;

use crate::cli::{args_minus_first_x, strip_flags};
use crate::completion::config_env_var;
use crate::external::look_path;
use crate::gostr::parse_bool;
use crate::model::{
    Command, Flag, HELP, Kind, NAME, ROOT, SUBCOMMANDS, flags_with_help, help_flag,
};
use crate::pflag::{self, Parsed};
use crate::{Done, Env};

pub const SHELL_COMP_REQUEST_CMD: &str = "__complete";
pub const SHELL_COMP_NO_DESC_REQUEST_CMD: &str = "__completeNoDesc";
const ACTIVE_HELP_MARKER: &[u8] = b"_activeHelp_ ";

/// `ShellCompDirective` bits.
pub const DIRECTIVE_ERROR: u32 = 1;
pub const DIRECTIVE_NO_SPACE: u32 = 2;
pub const DIRECTIVE_NO_FILE_COMP: u32 = 4;
pub const DIRECTIVE_FILTER_FILE_EXT: u32 = 8;
pub const DIRECTIVE_FILTER_DIRS: u32 = 16;
pub const DIRECTIVE_KEEP_ORDER: u32 = 32;
const DIRECTIVE_MAX: u32 = 64;
pub const DIRECTIVE_DEFAULT: u32 = 0;

/// The hidden command `initCompleteCmd` adds while it is being called.
pub const COMPLETE: Command = Command {
    name: SHELL_COMP_REQUEST_CMD,
    use_: "__complete [command-line]",
    short: "Request shell completion choices for the specified command-line",
    long: "__complete is a special command that is used by the shell completion logic\nto request completion choices for the specified command-line.",
    flags: &[],
    args: crate::model::ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: true,
};

/// `ShellCompDirective.string()`.
pub fn directive_string(d: u32) -> String {
    let names = [
        (DIRECTIVE_ERROR, "ShellCompDirectiveError"),
        (DIRECTIVE_NO_SPACE, "ShellCompDirectiveNoSpace"),
        (DIRECTIVE_NO_FILE_COMP, "ShellCompDirectiveNoFileComp"),
        (DIRECTIVE_FILTER_FILE_EXT, "ShellCompDirectiveFilterFileExt"),
        (DIRECTIVE_FILTER_DIRS, "ShellCompDirectiveFilterDirs"),
        (DIRECTIVE_KEEP_ORDER, "ShellCompDirectiveKeepOrder"),
    ];
    if d >= DIRECTIVE_MAX {
        return format!("ERROR: unexpected ShellCompDirective value: {d}");
    }
    let v: Vec<&str> = names
        .iter()
        .filter(|(bit, _)| d & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if v.is_empty() {
        "ShellCompDirectiveDefault".to_string()
    } else {
        v.join(", ")
    }
}

/// The environment the protocol reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompleteEnv {
    /// `BASH_COMP_DEBUG_FILE`.
    pub debug_file: Option<OsString>,
    /// `TBLS_COMPLETION_DESCRIPTIONS`, `COBRA_COMPLETION_DESCRIPTIONS`.
    pub descriptions: Option<String>,
    pub cobra_descriptions: Option<String>,
    /// `TBLS_ACTIVE_HELP`, `COBRA_ACTIVE_HELP`.
    pub active_help: Option<String>,
    pub cobra_active_help: Option<String>,
}

impl CompleteEnv {
    pub fn from_process() -> CompleteEnv {
        let get = |k: &str| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned());
        CompleteEnv {
            debug_file: std::env::var_os("BASH_COMP_DEBUG_FILE"),
            descriptions: get(&config_env_var(NAME, "COMPLETION_DESCRIPTIONS")),
            cobra_descriptions: get(&config_env_var("COBRA", "COMPLETION_DESCRIPTIONS")),
            active_help: get(&config_env_var(NAME, "ACTIVE_HELP")),
            cobra_active_help: get(&config_env_var("COBRA", "ACTIVE_HELP")),
        }
    }
}

/// What `__complete` prints, in order: `before` on stderr (the `[Debug] [Error]` line), `stdout`,
/// then `after` on stderr (`Completion ended with directive: ...`). Exit code 0.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Completed {
    pub before: Vec<u8>,
    pub stdout: Vec<u8>,
    pub after: Vec<u8>,
}

#[derive(Debug)]
pub enum Answer {
    Completed(Completed),
    /// The process ends early (`CheckErr` on a failed write to `BASH_COMP_DEBUG_FILE`).
    Done(Done),
    Decline(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Root,
    Sub(Command),
    Complete,
}

impl Target {
    fn disable_flag_parsing(self) -> bool {
        match self {
            Target::Root | Target::Complete => true,
            Target::Sub(c) => c.disable_flag_parsing,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Target::Root => ROOT.name,
            Target::Sub(c) => c.name,
            Target::Complete => COMPLETE.name,
        }
    }

    /// The command's own flags, sorted (`NonInheritedFlags().VisitAll`). The root disables
    /// flag parsing, so `getCompletions` never adds its help flag; `__complete` got its help
    /// flag from its own `execute`.
    fn flags(self) -> Vec<Flag> {
        match self {
            Target::Root => {
                let mut v = ROOT.flags.to_vec();
                v.sort_by(|a, b| a.name.cmp(b.name));
                v
            }
            Target::Sub(c) => flags_with_help(&c),
            Target::Complete => vec![help_flag(&COMPLETE)],
        }
    }
}

struct State<'a> {
    env: &'a Env,
    /// `completeCmd.commandCalledAs.name`: every `findNext` that resolves the command sets it.
    called_as: String,
    ext: Option<Vec<Vec<u8>>>,
}

/// `root.Find(args)` while the `__complete` command exists (it never fails for tbls).
fn find(args: &[String], st: &mut State) -> (Target, Vec<String>) {
    let words = strip_flags(args);
    let Some(next) = words.first() else {
        return (Target::Root, args.to_vec());
    };
    if let Some(c) = SUBCOMMANDS.iter().find(|c| c.name == *next) {
        return (Target::Sub(*c), args_minus_first_x(args, next.as_bytes()));
    }
    if *next == SHELL_COMP_REQUEST_CMD || *next == SHELL_COMP_NO_DESC_REQUEST_CMD {
        st.called_as = next.to_string();
        return (Target::Complete, args_minus_first_x(args, next.as_bytes()));
    }
    (Target::Root, args.to_vec())
}

/// `isFlagArg`.
fn is_flag_arg(arg: &[u8]) -> bool {
    (arg.len() >= 3 && &arg[..2] == b"--") || (arg.len() >= 2 && arg[0] == b'-' && arg[1] != b'-')
}

/// `findFlag(cmd, name)`: a one-byte name is a shorthand first.
fn find_flag(flags: &[Flag], name: &[u8]) -> Option<Flag> {
    if name.len() == 1 {
        return flags.iter().copied().find(|f| f.short == Some(name[0]));
    }
    flags.iter().copied().find(|f| f.name.as_bytes() == name)
}

struct FlagCheck {
    flag: Option<Flag>,
    args: Vec<String>,
    to_complete: String,
    /// `*flagCompError`.
    error: Option<Vec<u8>>,
}

/// `checkIfFlagCompletion(finalCmd, args, lastArg)`.
fn check_if_flag_completion(target: Target, args: Vec<String>, last_arg: String) -> FlagCheck {
    let unchanged = |args: Vec<String>, last: String| FlagCheck {
        flag: None,
        args,
        to_complete: last,
        error: None,
    };
    if target.disable_flag_parsing() {
        return unchanged(args, last_arg);
    }
    let mut flag_name: Vec<u8> = Vec::new();
    let mut trimmed_len = args.len();
    let mut flag_with_equal = false;
    let org_last_arg = last_arg.clone();
    let mut last = last_arg;
    let lb = last.as_bytes();
    if !lb.is_empty() && lb[0] == b'-' {
        match lb.iter().position(|&c| c == b'=') {
            Some(index) => {
                if lb[..index].starts_with(b"--") {
                    flag_name = lb[2..index].to_vec();
                } else {
                    flag_name = lb[index - 1..index].to_vec();
                }
                last = last[index + 1..].to_string();
                flag_with_equal = true;
            }
            None => return unchanged(args, last),
        }
    }
    if flag_name.is_empty()
        && let Some(prev) = args.last()
    {
        let pb = prev.as_bytes();
        if is_flag_arg(pb) && !pb.contains(&b'=') {
            flag_name = if pb.starts_with(b"--") {
                pb[2..].to_vec()
            } else {
                pb[pb.len() - 1..].to_vec()
            };
            trimmed_len = args.len() - 1;
        }
    }
    if flag_name.is_empty() {
        let mut args = args;
        args.truncate(trimmed_len);
        return unchanged(args, last);
    }
    let Some(flag) = find_flag(&target.flags(), &flag_name) else {
        let mut msg =
            format!("Subcommand '{}' does not support flag '", target.name()).into_bytes();
        msg.extend_from_slice(&flag_name);
        msg.push(b'\'');
        return FlagCheck {
            flag: None,
            args,
            to_complete: org_last_arg,
            error: Some(msg),
        };
    };
    if !flag_with_equal && !flag.no_opt_def_val().is_empty() {
        // A boolean flag takes no value: complete nouns.
        return unchanged(args, last);
    }
    let mut args = args;
    args.truncate(trimmed_len);
    FlagCheck {
        flag: Some(flag),
        args,
        to_complete: last,
        error: None,
    }
}

/// `getFlagNameCompletions(flag, toComplete)` (no hidden or deprecated flags in tbls).
fn flag_name_completions(f: &Flag, to_complete: &str, out: &mut Vec<Vec<u8>>) {
    let long = format!("--{}", f.name);
    if long.starts_with(to_complete) {
        out.push(format!("{long}\t{}", f.usage).into_bytes());
    }
    if let Some(c) = f.short {
        let short = format!("-{}", char::from(c));
        if short.starts_with(to_complete) {
            out.push(format!("{short}\t{}", f.usage).into_bytes());
        }
    }
}

/// Root's available subcommands (and its help command) whose name has the prefix.
fn subcommand_names(to_complete: &str, out: &mut Vec<Vec<u8>>) {
    for c in SUBCOMMANDS {
        if c.name.starts_with(to_complete) {
            out.push(format!("{}\t{}", c.name, c.short).into_bytes());
        }
    }
}

/// `getExtSubCmds("tbls")` (`cmd/root.go`): executable `tbls-*` files (not `tbls-driver-*`,
/// not directories) in the `PATH` directories, sorted and unique.
fn ext_sub_cmds(path: &str) -> Vec<Vec<u8>> {
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let mut dirs: Vec<&str> = Vec::new();
    if !path.is_empty() {
        for d in path.split(':') {
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    for p in dirs {
        if p.trim_matches(|c: char| c.is_whitespace()).is_empty() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(p) else {
            continue;
        };
        // os.ReadDir fails as a whole on a read error.
        let Ok(entries) = rd.collect::<Result<Vec<_>, _>>() else {
            continue;
        };
        for e in entries {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                continue;
            }
            #[cfg(unix)]
            let name = e.file_name().as_bytes().to_vec();
            #[cfg(not(unix))]
            let name = e.file_name().to_string_lossy().into_owned().into_bytes();
            if !name.starts_with(b"tbls-") || name.starts_with(b"tbls-driver-") {
                continue;
            }
            // e.Info() is an lstat.
            let Ok(md) = e.metadata() else { continue };
            #[cfg(unix)]
            let mode = md.permissions().mode();
            #[cfg(not(unix))]
            let mode = {
                let _ = md;
                0u32
            };
            if mode & 0o111 == 0 {
                continue;
            }
            out.push(name);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `strings.TrimPrefix(s, prefix) != s`, i.e. a non-empty prefix.
fn has_nonempty_prefix(s: &[u8], prefix: &[u8]) -> bool {
    !prefix.is_empty() && s.starts_with(prefix)
}

/// `genValidArgsFunc("tbls")` (`cmd/root.go`).
fn gen_valid_args(
    args: &[String],
    to_complete: &str,
    st: &mut State,
) -> Result<(Vec<Vec<u8>>, u32), String> {
    let to_c = args.first().map_or(to_complete, |a| a.as_str());
    let path = st.env.path.clone().unwrap_or_default();
    // `Env.path` is PATH's lossy text: a U+FFFD there may stand for bytes that are not UTF-8,
    // unless the process's PATH is exactly that (valid UTF-8) text.
    if path.contains('\u{fffd}')
        && std::env::var_os("PATH").and_then(|p| p.into_string().ok()) != Some(path.clone())
    {
        return Err("PATH is not valid UTF-8".into());
    }
    let subs = st.ext.get_or_insert_with(|| ext_sub_cmds(&path)).clone();
    let mut completions: Vec<Vec<u8>> = Vec::new();
    for sub in &subs {
        let trimmed = &sub[NAME.len() + 1..];
        let with_desc = || {
            let mut v = trimmed.to_vec();
            v.push(b'\t');
            v.extend_from_slice(sub);
            v
        };
        if args.is_empty() && to_complete.is_empty() {
            completions.push(with_desc());
        } else if trimmed == to_c.as_bytes() && !args.is_empty() {
            let mut sub_args = vec![SHELL_COMP_REQUEST_CMD.to_string()];
            sub_args.extend_from_slice(&args[1..]);
            sub_args.push(to_complete.to_string());
            // `sub` equals the UTF-8 argument here.
            let name = String::from_utf8_lossy(sub).into_owned();
            match exec_output(&name, &sub_args, st.env)? {
                Some(out) => {
                    let mut end = out.len();
                    while end > 0 && out[end - 1] == b'\n' {
                        end -= 1;
                    }
                    let lines: Vec<&[u8]> = out[..end].split(|&c| c == b'\n').collect();
                    for l in &lines[..lines.len() - 1] {
                        completions.push(l.to_vec());
                    }
                }
                None => return Ok((Vec::new(), DIRECTIVE_ERROR)),
            }
        } else if has_nonempty_prefix(trimmed, to_c.as_bytes()) {
            completions.push(with_desc());
        }
    }
    Ok((completions, DIRECTIVE_NO_FILE_COMP))
}

/// The `execerrdot` setting in `GODEBUG` (internal/godebug `parse`: `k=v` pairs separated by
/// commas, the last one wins, the name ends at the first `=`). `Err` for a bisect pattern
/// (`v#pattern`), which is not reproduced.
fn execerrdot(godebug: &str) -> Result<Option<&str>, String> {
    for seg in godebug.rsplit(',') {
        let Some((name, arg)) = seg.split_once('=') else {
            continue;
        };
        if name == "execerrdot" {
            if arg.contains('#') {
                return Err("GODEBUG execerrdot with a bisect pattern".into());
            }
            return Ok(Some(arg));
        }
    }
    Ok(None)
}

/// `exec.Command(name, args...).Output()`: `Some(stdout)` on success, `None` on any error
/// (not found, found in a relative `PATH` entry (`exec.ErrDot`, unless `GODEBUG` has
/// `execerrdot=0`), start failure, non-zero exit or signal). stdin is the null device, stderr
/// is captured and dropped.
fn exec_output(name: &str, args: &[String], env: &Env) -> Result<Option<Vec<u8>>, String> {
    if !cfg!(target_os = "linux") {
        return Err("os/exec lookup is Linux's".into());
    }
    let Some(found) = look_path(name.as_bytes(), env) else {
        return Ok(None);
    };
    let b = found.as_encoded_bytes();
    let path = if b.starts_with(b"/") {
        std::path::PathBuf::from(&found)
    } else {
        if execerrdot(env.godebug.as_deref().unwrap_or(""))? != Some("0") {
            return Ok(None);
        }
        // execve resolves a relative path against the working directory; Command::new
        // would search PATH for a name without a slash.
        if b.contains(&b'/') {
            std::path::PathBuf::from(&found)
        } else {
            std::path::Path::new(".").join(&found)
        }
    };
    let mut command = std::process::Command::new(&path);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.arg0(name);
    }
    command.args(args);
    match command.output() {
        Ok(o) if o.status.success() => Ok(Some(o.stdout)),
        _ => Ok(None),
    }
}

/// The help command's `ValidArgsFunction` (cobra `InitDefaultHelpCmd`).
fn help_valid_args(args: &[String], to_complete: &str, st: &mut State) -> (Vec<Vec<u8>>, u32) {
    let mut completions = Vec::new();
    if find(args, st).0 == Target::Root {
        subcommand_names(to_complete, &mut completions);
    }
    (completions, DIRECTIVE_NO_FILE_COMP)
}

struct Got {
    completions: Vec<Vec<u8>>,
    directive: u32,
    error: Option<Vec<u8>>,
}

fn got(completions: Vec<Vec<u8>>, directive: u32, error: Option<Vec<u8>>) -> Got {
    Got {
        completions,
        directive,
        error,
    }
}

/// `go`'s `%v` for a `[]string`.
fn go_slice(v: &[String]) -> String {
    format!("[{}]", v.join(" "))
}

/// `completeCmd.getCompletions(args)`; `args` is not empty.
fn get_completions(args: &[String], st: &mut State) -> Result<Got, String> {
    let (to_complete, trimmed) = match args.split_last() {
        Some((l, t)) => (l.clone(), t),
        None => (String::new(), args),
    };
    let (target, final_args) = find(trimmed, st);
    let disable = target.disable_flag_parsing();
    let flags = target.flags();
    let check = check_if_flag_completion(target, final_args, to_complete);
    let (flag, mut final_args, to_complete) = (check.flag, check.args, check.to_complete);

    let mut flag_completion = true;
    let mut parsed: Option<Parsed> = None;
    if !disable {
        let mut with_dash = final_args.clone();
        with_dash.push("--".to_string());
        // If this parse fails, the next one fails as well (it lacks only the final "--").
        let new_arg_count = pflag::parse(&flags, &with_dash).map_or(0, |p| p.args.len());
        let p = match pflag::parse(&flags, &final_args) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!(
                    "Error while parsing flags from args {}: {e}",
                    go_slice(&final_args)
                );
                return Ok(got(Vec::new(), DIRECTIVE_DEFAULT, Some(msg.into_bytes())));
            }
        };
        if new_arg_count > p.args.len() {
            flag_completion = false;
        }
        parsed = Some(p);
    }
    if let Some(e) = check.error
        && flag_completion
    {
        return Ok(got(Vec::new(), DIRECTIVE_DEFAULT, Some(e)));
    }
    let changed = |name: &str| parsed.as_ref().is_some_and(|p| p.given(name));
    // helpOrVersionFlagPresent (tbls has no version flag).
    if changed("help") {
        return Ok(got(Vec::new(), DIRECTIVE_NO_FILE_COMP, None));
    }
    if let Some(p) = &parsed {
        final_args = p.args.clone();
    }

    let mut completions: Vec<Vec<u8>> = Vec::new();
    let mut directive;
    if flag.is_none()
        && to_complete.starts_with('-')
        && !to_complete.contains('=')
        && flag_completion
    {
        for f in &flags {
            if !changed(f.name) || f.kind == Kind::StringSlice {
                flag_name_completions(f, &to_complete, &mut completions);
            }
        }
        directive = DIRECTIVE_NO_FILE_COMP;
        if completions.len() == 1 && completions[0].ends_with(b"=") {
            directive = DIRECTIVE_NO_SPACE;
        }
        if !disable {
            return Ok(got(completions, directive, None));
        }
    } else {
        directive = DIRECTIVE_DEFAULT;
        if flag.is_none() {
            let found_local_flag = flags.iter().any(|f| changed(f.name));
            if final_args.is_empty() && !found_local_flag && target == Target::Root {
                subcommand_names(&to_complete, &mut completions);
                directive = DIRECTIVE_NO_FILE_COMP;
            }
            if let Target::Sub(c) = target
                && !c.valid_args.is_empty()
            {
                if final_args.is_empty() {
                    for v in c.valid_args {
                        if v.starts_with(to_complete.as_str()) {
                            completions.push(v.as_bytes().to_vec());
                        }
                    }
                    directive = DIRECTIVE_NO_FILE_COMP;
                }
                return Ok(got(completions, directive, None));
            }
        }
    }

    // No flag of tbls has a completion function; a flag value completes nothing.
    if !(flag.is_some() && flag_completion) {
        let comps = match target {
            Target::Root => Some(gen_valid_args(&final_args, &to_complete, st)?),
            Target::Sub(c) if c == HELP => Some(help_valid_args(&final_args, &to_complete, st)),
            _ => None,
        };
        if let Some((comps, d)) = comps {
            completions.extend(comps);
            directive = d;
        }
    }
    Ok(got(completions, directive, None))
}

fn is_go_space(c: char) -> bool {
    // unicode.IsSpace is the White_Space property, as char::is_whitespace.
    c.is_whitespace()
}

/// The rune at the start of `b` if it is valid UTF-8 (`utf8.DecodeRune` without RuneError).
fn first_rune(b: &[u8]) -> Option<(char, usize)> {
    (1..=b.len().min(4)).find_map(|w| {
        let s = std::str::from_utf8(&b[..w]).ok()?;
        s.chars().next().map(|c| (c, w))
    })
}

fn last_rune(b: &[u8]) -> Option<(char, usize)> {
    (1..=b.len().min(4)).find_map(|w| {
        let s = std::str::from_utf8(&b[b.len() - w..]).ok()?;
        s.chars().next().map(|c| (c, w))
    })
}

/// `strings.TrimSpace` on bytes.
fn trim_space(mut b: &[u8]) -> &[u8] {
    while let Some((c, w)) = first_rune(b) {
        if !is_go_space(c) {
            break;
        }
        b = &b[w..];
    }
    while let Some((c, w)) = last_rune(b) {
        if !is_go_space(c) {
            break;
        }
        b = &b[..b.len() - w];
    }
    b
}

fn first_field(b: &[u8], sep: u8) -> &[u8] {
    match b.iter().position(|&c| c == sep) {
        Some(i) => &b[..i],
        None => b,
    }
}

/// `CompDebug(msg, true)`: append to `BASH_COMP_DEBUG_FILE` if set, then the same on stderr. A
/// failed write ends the process (`WriteStringAndCheck`).
fn comp_debug(msg: &[u8], cenv: &CompleteEnv, stderr: &mut Vec<u8>) -> Result<(), Answer> {
    if let Some(path) = cenv.debug_file.as_ref().filter(|p| !p.is_empty()) {
        let mut opts = std::fs::OpenOptions::new();
        opts.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        // EPIPE on BASH_COMP_DEBUG_FILE=/dev/stdout with a broken stdout is the write's error
        // in Go (CheckErr prints it).
        if let Ok(mut f) = opts.open(path)
            && let Err(e) = gostdio::file_writes(|| f.write_all(msg))
        {
            {
                let Some(errno) = e.raw_os_error().and_then(crate::gosys::errno_text) else {
                    return Err(Answer::Decline(format!("BASH_COMP_DEBUG_FILE write: {e}")));
                };
                #[cfg(unix)]
                let p = {
                    use std::os::unix::ffi::OsStrExt;
                    path.as_bytes().to_vec()
                };
                #[cfg(not(unix))]
                let p = path.to_string_lossy().into_owned().into_bytes();
                let mut text = b"Error: write ".to_vec();
                text.extend_from_slice(&p);
                text.extend_from_slice(b": ");
                text.extend_from_slice(errno.as_bytes());
                text.push(b'\n');
                return Err(Answer::Done(Done {
                    stdout: Vec::new(),
                    stderr: text,
                    code: 1,
                    ..Done::default()
                }));
            }
        }
    }
    stderr.extend_from_slice(msg);
    Ok(())
}

/// The `__complete` command's `Run` with its arguments (at least one). `called_as` is the
/// word that named the command (`__complete` or `__completeNoDesc`).
pub fn complete(called_as: &str, args: &[String], env: &Env, cenv: &CompleteEnv) -> Answer {
    let mut st = State {
        env,
        called_as: called_as.to_string(),
        ext: None,
    };
    let g = match get_completions(args, &mut st) {
        Ok(g) => g,
        Err(reason) => return Answer::Decline(reason),
    };
    let mut done = Completed::default();
    if let Some(e) = &g.error {
        let mut msg = b"[Debug] [Error] ".to_vec();
        msg.extend_from_slice(e);
        msg.push(b'\n');
        if let Err(a) = comp_debug(&msg, cenv, &mut done.before) {
            return a;
        }
    }
    let mut no_descriptions = st.called_as == SHELL_COMP_NO_DESC_REQUEST_CMD;
    if !no_descriptions {
        let v = match cenv.descriptions.as_deref() {
            Some(v) if !v.is_empty() => v,
            _ => cenv.cobra_descriptions.as_deref().unwrap_or(""),
        };
        if let Ok(b) = parse_bool(v) {
            no_descriptions = !b;
        }
    }
    let active = if cenv.cobra_active_help.as_deref() == Some("0") {
        "0"
    } else {
        cenv.active_help.as_deref().unwrap_or("")
    };
    let no_active_help = active == "0";
    for comp in &g.completions {
        if no_active_help && comp.starts_with(ACTIVE_HELP_MARKER) {
            continue;
        }
        let mut c: &[u8] = comp;
        if no_descriptions {
            c = first_field(c, b'\t');
        }
        c = first_field(c, b'\n');
        c = trim_space(c);
        done.stdout.extend_from_slice(c);
        done.stdout.push(b'\n');
    }
    done.stdout
        .extend_from_slice(format!(":{}\n", g.directive).as_bytes());
    done.after.extend_from_slice(
        format!(
            "Completion ended with directive: {}\n",
            directive_string(g.directive)
        )
        .as_bytes(),
    );
    Answer::Completed(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(words: &[&str]) -> Completed {
        let args: Vec<String> = words.iter().map(|s| s.to_string()).collect();
        let env = Env {
            path: Some("/nonexistent".into()),
            ..Env::default()
        };
        match complete("__complete", &args, &env, &CompleteEnv::default()) {
            Answer::Completed(c) => c,
            other => panic!("{other:?}"),
        }
    }

    fn out(c: &Completed) -> String {
        String::from_utf8(c.stdout.clone()).unwrap()
    }

    #[test]
    fn root_and_flags() {
        let c = run(&["d"]);
        assert_eq!(
            out(&c),
            "diff\tdiff database and ( document or database )\ndoc\tdocument a database\n:4\n"
        );
        assert_eq!(
            c.after,
            b"Completion ended with directive: ShellCompDirectiveNoFileComp\n"
        );
        assert_eq!(
            out(&run(&["doc", "--t"])),
            "--table\ttarget table (tables to include)\n:4\n"
        );
        assert_eq!(out(&run(&["doc", "-t", ""])), ":0\n");
        assert_eq!(out(&run(&["completion", "z"])), "zsh\n:4\n");
        let c = run(&["doc", "-x="]);
        assert_eq!(
            c.before,
            b"[Debug] [Error] Subcommand 'doc' does not support flag 'x'\n"
        );
        assert_eq!(out(&c), ":0\n");
    }

    #[test]
    fn trimming() {
        assert_eq!(trim_space(b" \t a b\xc2\xa0\n"), b"a b");
        assert_eq!(trim_space(b"\xc2 x \xe3\x80\x80"), b"\xc2 x");
        assert_eq!(
            directive_string(5),
            "ShellCompDirectiveError, ShellCompDirectiveNoFileComp"
        );
        assert_eq!(
            directive_string(64),
            "ERROR: unexpected ShellCompDirective value: 64"
        );
        assert_eq!(execerrdot("a=1,execerrdot=0,b=2"), Ok(Some("0")));
        assert_eq!(execerrdot("execerrdot=0,execerrdot=1"), Ok(Some("1")));
        assert_eq!(execerrdot("execerrdot,x=execerrdot=0"), Ok(None));
        assert!(execerrdot("execerrdot=0#x").is_err());
    }
}
