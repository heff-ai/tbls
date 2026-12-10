//! cobra's help output for tbls: `defaultHelpFunc` around tbls' `rootUsageTemplate`
//! (`cmd/root.go:76-99`), with pflag's `FlagUsagesWrapped(0)`.

use crate::gostr::quote;
use crate::model::{
    Command, Flag, Kind, NAME, SUBCOMMANDS, command_path, flags_with_help, is_root,
};

/// cobra's `minNamePadding` (no command name is longer).
const NAME_PADDING: usize = 11;

/// `strings.TrimRightFunc(s, unicode.IsSpace)`.
fn trim_right_space(s: &str) -> &str {
    s.trim_end_matches(|c: char| {
        matches!(
            c,
            '\t' | '\n' | '\x0b' | '\x0c' | '\r' | ' ' | '\u{85}' | '\u{a0}'
        ) || (c > '\u{ff}' && c.is_whitespace())
    })
}

/// pflag `defaultIsZeroValue`.
fn default_is_zero(f: &Flag) -> bool {
    match f.kind {
        Kind::Bool => f.def == "false" || f.def.is_empty(),
        Kind::Int => f.def == "0",
        Kind::String => f.def.is_empty(),
        Kind::StringSlice => f.def == "[]",
    }
}

/// pflag `FlagUsagesWrapped(0)` over `flags` (already sorted, none hidden or deprecated).
pub fn flag_usages(flags: &[Flag]) -> String {
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut maxlen = 0usize;
    for f in flags {
        let mut line = match f.short {
            Some(c) => format!("  -{}, --{}", char::from(c), f.name),
            None => format!("      --{}", f.name),
        };
        // UnquoteUsage: no back-quoted names in tbls' usages.
        let varname = match f.kind {
            Kind::Bool => "",
            Kind::String => "string",
            Kind::StringSlice => "strings",
            Kind::Int => "int",
        };
        if !varname.is_empty() {
            line.push(' ');
            line.push_str(varname);
        }
        // Bool NoOptDefVal is "true": nothing is shown.
        if line.len() + 1 > maxlen {
            maxlen = line.len() + 1;
        }
        let mut usage = f.usage.to_string();
        if !default_is_zero(f) {
            if f.kind == Kind::String {
                usage.push_str(&format!(" (default {})", quote(f.def)));
            } else {
                usage.push_str(&format!(" (default {})", f.def));
            }
        }
        lines.push((line, usage));
    }
    let mut out = String::new();
    for (left, usage) in lines {
        // fmt.Fprintln(buf, line[:sidx], spacing, wrap(maxlen+2, 0, usage))
        let sidx = left.len();
        let spacing = " ".repeat(maxlen - sidx);
        let usage = usage.replace('\n', &format!("\n{}", " ".repeat(maxlen + 2)));
        out.push_str(&format!("{left} {spacing} {usage}\n"));
    }
    out
}

/// `UseLine()` for a command whose flags include the help flag.
fn use_line(cmd: &Command) -> String {
    let useline = if is_root(cmd) {
        cmd.use_.to_string()
    } else {
        format!("{NAME} {}", cmd.use_)
    };
    if useline.contains("[flags]") {
        useline
    } else {
        format!("{useline} [flags]")
    }
}

/// `UsageString()` with `rootUsageTemplate`, for a command that has its help flag.
pub fn usage_string(cmd: &Command) -> String {
    let root = is_root(cmd);
    let mut out = String::from("Usage:");
    // Every tbls command is runnable.
    let ul = use_line(cmd);
    if ul != "tbls [flags]" {
        out.push_str("\n  ");
        out.push_str(&ul);
    }
    if root {
        out.push_str(&format!("\n  {} [command]", command_path(cmd)));
        out.push_str("\n\nAvailable Commands:");
        for c in SUBCOMMANDS {
            out.push_str(&format!(
                "\n  {:<width$} {}",
                c.name,
                c.short,
                width = NAME_PADDING
            ));
        }
    }
    // HasAvailableLocalFlags: the help flag at least.
    out.push_str("\n\nFlags:\n");
    out.push_str(trim_right_space(&flag_usages(&flags_with_help(cmd))));
    if root {
        out.push_str(&format!(
            "\n\nUse \"{} [command] --help\" for more information about a command.",
            command_path(cmd)
        ));
    }
    out.push('\n');
    out
}

/// The help `HelpFunc()` prints on stdout (`defaultHelpFunc`).
pub fn help(cmd: &Command) -> String {
    let usage = if cmd.long.is_empty() {
        cmd.short
    } else {
        cmd.long
    };
    let usage = trim_right_space(usage);
    let mut out = String::new();
    if !usage.is_empty() {
        out.push_str(usage);
        out.push_str("\n\n");
    }
    out.push_str(&usage_string(cmd));
    out
}
