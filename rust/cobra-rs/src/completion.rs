//! cobra v1.10.2's completion script generators for tbls' command tree: `GenBashCompletion`
//! (bash_completions.go, the legacy v1 script that walks the tree), `GenZshCompletion`,
//! `GenFishCompletion(w, true)` and `GenPowerShellCompletion` (templates around the
//! `__complete` protocol). The templates in `templates/` are cobra's, verbatim
//! (Apache-2.0, Copyright 2013-2023 The Cobra Authors).

use crate::gofmt::sprintf;
use crate::gostr::quote;
use crate::model::{Command, Flag, ROOT, SUBCOMMANDS, command_path, help_flag, is_root};

const BASH_PREAMBLE: &str = include_str!("templates/bash_preamble.tmpl");
const BASH_POSTSCRIPT: &str = include_str!("templates/bash_postscript.tmpl");
const BASH_COMPLETE: &str = include_str!("templates/bash_complete.tmpl");
const ZSH: &str = include_str!("templates/zsh.tmpl");
const FISH: &str = include_str!("templates/fish.tmpl");
const POWERSHELL: &str = include_str!("templates/powershell.tmpl");

const SHELL_COMP_REQUEST_CMD: &str = "__complete";
const SHELL_COMP_NO_DESC_REQUEST_CMD: &str = "__completeNoDesc";
/// ShellCompDirectiveError, NoSpace, NoFileComp, FilterFileExt, FilterDirs, KeepOrder.
const DIRECTIVES: [&str; 6] = ["1", "2", "4", "8", "16", "32"];
const ACTIVE_HELP_MARKER: &str = "_activeHelp_ ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    PowerShell,
}

impl Shell {
    pub fn from_arg(s: &str) -> Option<Shell> {
        match s {
            "bash" => Some(Shell::Bash),
            "zsh" => Some(Shell::Zsh),
            "fish" => Some(Shell::Fish),
            "powershell" => Some(Shell::PowerShell),
            _ => None,
        }
    }
}

/// `configEnvVar(name, suffix)`: upper case, anything but `[A-Z0-9_]` replaced by `_`.
pub(crate) fn config_env_var(name: &str, suffix: &str) -> String {
    format!("{name}_{suffix}")
        .to_uppercase()
        .chars()
        .map(|c| {
            if c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn active_help_env_var(name: &str) -> String {
    config_env_var(name, "ACTIVE_HELP")
}

/// The script `tbls completion <shell>` writes. `executed` is the command cobra is executing
/// (it alone carries the help flag at generation time): `completion` for tbls.
pub fn generate(shell: Shell) -> String {
    let name = ROOT.name;
    let name_for_var = name.replace(['-', ':'], "_");
    let directives = DIRECTIVES;
    match shell {
        Shell::Bash => gen_bash(COMPLETION_EXECUTED),
        Shell::Zsh => sprintf(
            ZSH,
            &[
                name,
                SHELL_COMP_REQUEST_CMD,
                directives[0],
                directives[1],
                directives[2],
                directives[3],
                directives[4],
                directives[5],
                ACTIVE_HELP_MARKER,
            ],
        ),
        Shell::Fish => {
            let mut out = sprintf(
                "# fish completion for %-36s -*- shell-script -*-\n",
                &[name],
            );
            out.push_str(&sprintf(
                FISH,
                &[
                    &name_for_var,
                    name,
                    SHELL_COMP_REQUEST_CMD,
                    directives[0],
                    directives[1],
                    directives[2],
                    directives[3],
                    directives[4],
                    directives[5],
                    &active_help_env_var(name),
                ],
            ));
            out
        }
        Shell::PowerShell => sprintf(
            POWERSHELL,
            &[
                name,
                &name_for_var,
                SHELL_COMP_NO_DESC_REQUEST_CMD,
                directives[0],
                directives[1],
                directives[2],
                directives[3],
                directives[4],
                directives[5],
                &active_help_env_var(name),
            ],
        ),
    }
}

/// The name of the command being executed while the script is generated.
const COMPLETION_EXECUTED: &str = "completion";

fn gen_bash(executed: &str) -> String {
    let name = ROOT.name;
    let mut buf = sprintf(
        "# bash completion for %-36s -*- shell-script -*-\n",
        &[name],
    );
    buf.push_str(&sprintf(
        BASH_PREAMBLE,
        &[
            name,
            SHELL_COMP_NO_DESC_REQUEST_CMD,
            DIRECTIVES[0],
            DIRECTIVES[1],
            DIRECTIVES[2],
            DIRECTIVES[3],
            DIRECTIVES[4],
            &active_help_env_var(name),
        ],
    ));
    // BashCompletionFunction is empty.
    for c in SUBCOMMANDS {
        // Every subcommand is available or is the help command.
        gen_command(&mut buf, c, executed);
    }
    gen_command(&mut buf, &ROOT, executed);
    // writePostscript
    let pname = name.replace(':', "__");
    buf.push_str(&format!("__start_{pname}()\n"));
    buf.push_str(&sprintf(BASH_POSTSCRIPT, &[&pname]));
    buf.push_str(&sprintf(BASH_COMPLETE, &[&pname, &pname, &pname, &pname]));
    buf.push_str("# ex: ts=4 sw=4 et filetype=sh\n");
    buf
}

/// The flags a command has while the script is generated, sorted by name.
fn generation_flags(cmd: &Command, executed: &str) -> Vec<Flag> {
    let mut v: Vec<Flag> = cmd.flags.to_vec();
    if !is_root(cmd) && cmd.name == executed {
        v.push(help_flag(cmd));
    }
    v.sort_by(|a, b| a.name.cmp(b.name));
    v
}

fn gen_command(buf: &mut String, cmd: &Command, executed: &str) {
    let command_name = command_path(cmd).replace(' ', "_").replace(':', "__");
    if is_root(cmd) {
        buf.push_str(&format!("_{command_name}_root_command()\n{{\n"));
    } else {
        buf.push_str(&format!("_{command_name}()\n{{\n"));
    }
    buf.push_str(&format!("    last_command={}\n", quote(&command_name)));
    buf.push('\n');
    buf.push_str("    command_aliases=()\n");
    buf.push('\n');

    // writeCommands
    buf.push_str("    commands=()\n");
    if is_root(cmd) {
        for c in SUBCOMMANDS {
            buf.push_str(&format!("    commands+=({})\n", quote(c.name)));
        }
    }
    buf.push('\n');

    // writeFlags
    buf.push_str(
        "    flags=()
    two_word_flags=()
    local_nonpersistent_flags=()
    flags_with_completion=()
    flags_completion=()

",
    );
    if cmd.disable_flag_parsing {
        buf.push_str("    flag_parsing_disabled=1\n");
    }
    for f in generation_flags(cmd, executed) {
        let two_word = f.no_opt_def_val().is_empty();
        // writeFlag
        buf.push_str(&format!(
            "    flags+=(\"--{}{}\")\n",
            f.name,
            if two_word { "=" } else { "" }
        ));
        if two_word {
            buf.push_str(&format!("    two_word_flags+=(\"--{}\")\n", f.name));
        }
        // writeShortFlag
        if let Some(c) = f.short {
            buf.push_str(&format!(
                "    {}flags+=(\"-{}\")\n",
                if two_word { "two_word_" } else { "" },
                char::from(c)
            ));
        }
        // writeLocalNonPersistentFlag
        buf.push_str(&format!(
            "    local_nonpersistent_flags+=(\"--{}\")\n",
            f.name
        ));
        if two_word {
            buf.push_str(&format!(
                "    local_nonpersistent_flags+=(\"--{}=\")\n",
                f.name
            ));
        }
        if let Some(c) = f.short {
            buf.push_str(&format!(
                "    local_nonpersistent_flags+=(\"-{}\")\n",
                char::from(c)
            ));
        }
    }
    buf.push('\n');

    // writeRequiredFlag: no flag is marked required.
    buf.push_str("    must_have_one_flag=()\n");
    // writeRequiredNouns
    buf.push_str("    must_have_one_noun=()\n");
    let mut valid: Vec<&str> = cmd.valid_args.to_vec();
    valid.sort_unstable();
    for v in valid {
        let v = v.split('\t').next().unwrap_or(v);
        buf.push_str(&format!("    must_have_one_noun+=({})\n", quote(v)));
    }
    if cmd.has_valid_args_function {
        buf.push_str("    has_completion_function=1\n");
    }
    // writeArgAliases
    buf.push_str("    noun_aliases=()\n");
    buf.push_str("}\n\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_var() {
        assert_eq!(active_help_env_var("tbls"), "TBLS_ACTIVE_HELP");
        assert_eq!(active_help_env_var("my-cli.x"), "MY_CLI_X_ACTIVE_HELP");
    }
}
