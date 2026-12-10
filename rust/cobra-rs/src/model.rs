//! tbls' cobra command tree (`cmd/*.go`): every command, its texts and its pflag flags, in the
//! order cobra sorts them (`EnableCommandSorting`, `SortFlags`).

/// `version.Name`.
pub const NAME: &str = "tbls";
/// `version.Version` (`version/version.go`).
pub const VERSION: &str = "1.97.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    String,
    Bool,
    StringSlice,
    Int,
}

impl Kind {
    /// pflag `Value.Type()`.
    pub fn type_name(self) -> &'static str {
        match self {
            Kind::String => "string",
            Kind::Bool => "bool",
            Kind::StringSlice => "stringSlice",
            Kind::Int => "int",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flag {
    pub name: &'static str,
    pub short: Option<u8>,
    pub kind: Kind,
    /// pflag `DefValue` (the default as `Value.String()` prints it).
    pub def: &'static str,
    pub usage: &'static str,
}

impl Flag {
    /// pflag `NoOptDefVal`: `"true"` for bools, empty otherwise.
    pub fn no_opt_def_val(&self) -> &'static str {
        if self.kind == Kind::Bool { "true" } else { "" }
    }
}

const fn s(name: &'static str, short: Option<u8>, usage: &'static str) -> Flag {
    Flag {
        name,
        short,
        kind: Kind::String,
        def: "",
        usage,
    }
}
const fn b(name: &'static str, short: Option<u8>, usage: &'static str) -> Flag {
    Flag {
        name,
        short,
        kind: Kind::Bool,
        def: "false",
        usage,
    }
}
const fn ss(name: &'static str, usage: &'static str) -> Flag {
    Flag {
        name,
        short: None,
        kind: Kind::StringSlice,
        def: "[]",
        usage,
    }
}
const fn int(name: &'static str, usage: &'static str) -> Flag {
    Flag {
        name,
        short: None,
        kind: Kind::Int,
        def: "0",
        usage,
    }
}

/// How a command checks its positional arguments (`Command.Args`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgsRule {
    /// `Args` nil (`legacyArgs` in `Find`, `ArbitraryArgs` in `ValidateArgs`), or
    /// `cobra.ArbitraryArgs`.
    Arbitrary,
    /// `cobra.MaximumNArgs(n)`.
    Maximum(usize),
    /// `cmd/completion.go`'s own check: exactly one argument, then `cobra.OnlyValidArgs`.
    Completion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command {
    pub name: &'static str,
    pub use_: &'static str,
    pub short: &'static str,
    pub long: &'static str,
    /// Flags as defined (the help flag is added by cobra when needed).
    pub flags: &'static [Flag],
    pub args: ArgsRule,
    pub valid_args: &'static [&'static str],
    pub has_valid_args_function: bool,
    pub disable_flag_parsing: bool,
}

const FLAG_DSN: Flag = s("dsn", None, "data source name");
const FLAG_CONFIG: Flag = s("config", Some(b'c'), "config file path");
const FLAG_WHEN: Flag = s("when", None, "command execute condition");
const FLAG_SORT: Flag = b("sort", None, "sort");
const FLAG_ADJUST: Flag = b("adjust-table", Some(b'j'), "adjust column width of table");
const FLAG_TABLE: Flag = ss("table", "target table (tables to include)");
const FLAG_INCLUDE: Flag = ss("include", "tables to include");
const FLAG_EXCLUDE: Flag = ss("exclude", "tables to exclude");
const FLAG_LABEL: Flag = ss("label", "table labels to be included");
const FLAG_DISTANCE: Flag = int(
    "distance",
    "distance between related tables to be displayed",
);

/// `cmd/root.go:216-221`.
pub const ROOT: Command = Command {
    name: "tbls",
    use_: "tbls",
    short: "tbls is a CI-Friendly tool for document a database, written in Go.",
    long: "tbls is a CI-Friendly tool for document a database, written in Go.",
    flags: &[FLAG_CONFIG, FLAG_DSN, FLAG_WHEN],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: true,
    disable_flag_parsing: true,
};

/// `cmd/completion.go`.
pub const COMPLETION: Command = Command {
    name: "completion",
    use_: "completion",
    short: "output shell completion code",
    long: "output shell completion code.
To configure your shell to load completions for each session

# bash
echo '. <(tbls completion bash)' > ~/.bashrc

# zsh
tbls completion zsh > $fpath[1]/_tbls

# fish
tbls completion fish ~/.config/fish/completions/tbls.fish
",
    flags: &[s("out", Some(b'o'), "output file path")],
    args: ArgsRule::Completion,
    valid_args: &["bash", "zsh", "fish", "powershell"],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// `cmd/coverage.go:120-124`.
pub const COVERAGE: Command = Command {
    name: "coverage",
    use_: "coverage [DSN]",
    short: "measure document coverage",
    long: "'tbls coverage' measure document coverage.",
    flags: &[
        FLAG_CONFIG,
        FLAG_DSN,
        s("format", Some(b't'), "output format"),
        FLAG_WHEN,
    ],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// `cmd/diff.go:170-175`.
pub const DIFF: Command = Command {
    name: "diff",
    use_: "diff [DSN] [DSN_OR_DOC_PATH]",
    short: "diff database and ( document or database )",
    long: "'tbls diff' shows the difference between database schema and ( generated document or other database schema ).",
    flags: &[
        FLAG_ADJUST,
        FLAG_CONFIG,
        s(
            "er-format",
            Some(b't'),
            "ER diagrams output format (png, svg, jpg, ...). default: svg",
        ),
        FLAG_SORT,
        FLAG_WHEN,
    ],
    args: ArgsRule::Maximum(2),
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// `cmd/doc.go:165-179`.
pub const DOC: Command = Command {
    name: "doc",
    use_: "doc [DSN] [DOC_PATH]",
    short: "document a database",
    long: "'tbls doc' analyzes a database and generate document in GitHub Friendly Markdown format.",
    flags: &[
        FLAG_ADJUST,
        s("base-url", Some(b'b'), "base url for links"),
        FLAG_CONFIG,
        FLAG_DSN,
        s(
            "er-format",
            Some(b't'),
            "ER diagrams output format (png, jpg, svg, mermaid). default: svg",
        ),
        FLAG_EXCLUDE,
        b("force", Some(b'f'), "force"),
        FLAG_INCLUDE,
        FLAG_LABEL,
        b(
            "rm-dist",
            None,
            "remove files in docPath before generating documents",
        ),
        FLAG_SORT,
        FLAG_TABLE,
        FLAG_WHEN,
        b("without-er", None, "no generate ER diagrams"),
    ],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// cobra's default help command (`InitDefaultHelpCmd`).
pub const HELP: Command = Command {
    name: "help",
    use_: "help [command]",
    short: "Help about any command",
    long: "Help provides help for any command in the application.
Simply type tbls help [path to command] for full details.",
    flags: &[],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: true,
    disable_flag_parsing: false,
};

/// `cmd/lint.go:115-118`.
pub const LINT: Command = Command {
    name: "lint",
    use_: "lint [DSN] [DOC_PATH]",
    short: "check database document",
    long: "'tbls lint' check database document.",
    flags: &[FLAG_CONFIG, FLAG_DSN, FLAG_WHEN],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// `cmd/ls.go:130-138`.
pub const LS: Command = Command {
    name: "ls",
    use_: "ls",
    short: "list schema resources",
    long: "list schema resources.",
    flags: &[
        FLAG_CONFIG,
        FLAG_DISTANCE,
        FLAG_DSN,
        FLAG_EXCLUDE,
        FLAG_INCLUDE,
        FLAG_LABEL,
        b("long", Some(b'l'), "list in the long format"),
        FLAG_TABLE,
    ],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// `cmd/out.go:185-197`.
pub const OUT: Command = Command {
    name: "out",
    use_: "out [DSN]",
    short: "analyzes a database and output",
    long: "'tbls out' analyzes a database and output.",
    flags: &[
        FLAG_CONFIG,
        FLAG_DISTANCE,
        FLAG_DSN,
        FLAG_EXCLUDE,
        Flag {
            name: "format",
            short: Some(b't'),
            kind: Kind::String,
            def: "json",
            usage: "output format",
        },
        FLAG_INCLUDE,
        FLAG_LABEL,
        s("out", Some(b'o'), "output file path"),
        FLAG_SORT,
        FLAG_TABLE,
        s(
            "viewpoint",
            None,
            "output only the specified viewpoint (by id, or by index); with -t md the viewpoint document (groups + ER) is generated",
        ),
        FLAG_WHEN,
    ],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// `cmd/version.go`.
pub const VERSION_CMD: Command = Command {
    name: "version",
    use_: "version",
    short: "print tbls version",
    long: "print tbls version.",
    flags: &[],
    args: ArgsRule::Arbitrary,
    valid_args: &[],
    has_valid_args_function: false,
    disable_flag_parsing: false,
};

/// Root's subcommands as `Commands()` returns them (sorted by name). The hidden `__complete`
/// command exists only while it is being called and is handled apart.
pub const SUBCOMMANDS: &[Command] = &[
    COMPLETION,
    COVERAGE,
    DIFF,
    DOC,
    HELP,
    LINT,
    LS,
    OUT,
    VERSION_CMD,
];

/// The help flag `InitDefaultHelpFlag` adds to a command.
pub fn help_flag(cmd: &Command) -> Flag {
    Flag {
        name: "help",
        short: Some(b'h'),
        kind: Kind::Bool,
        def: "false",
        usage: help_usage(cmd.name),
    }
}

fn help_usage(name: &str) -> &'static str {
    match name {
        "tbls" => "help for tbls",
        "completion" => "help for completion",
        "coverage" => "help for coverage",
        "diff" => "help for diff",
        "doc" => "help for doc",
        "help" => "help for help",
        "lint" => "help for lint",
        "ls" => "help for ls",
        "out" => "help for out",
        "version" => "help for version",
        "__complete" => "help for __complete",
        _ => "help for this command",
    }
}

/// A command's flags with the help flag, sorted by name (pflag `VisitAll` with `SortFlags`).
pub fn flags_with_help(cmd: &Command) -> Vec<Flag> {
    let mut v: Vec<Flag> = cmd.flags.to_vec();
    v.push(help_flag(cmd));
    v.sort_by(|a, b| a.name.cmp(b.name));
    v
}

/// `CommandPath()`.
pub fn command_path(cmd: &Command) -> String {
    if cmd.name == ROOT.name && cmd.use_ == ROOT.use_ {
        NAME.to_string()
    } else {
        format!("{NAME} {}", cmd.name)
    }
}

pub fn is_root(cmd: &Command) -> bool {
    *cmd == ROOT
}

pub fn find_subcommand(name: &str) -> Option<Command> {
    SUBCOMMANDS.iter().copied().find(|c| c.name == name)
}
