//! The flags each cobra command of the original defines (`cmd/*.go`, `init`). `-h`/`--help`
//! are left out on purpose: the parser declines them and the original prints cobra's help.

use crate::flags::{Kind, Spec};

const fn s(name: &'static str, short: Option<char>) -> Spec {
    Spec::new(name, short, Kind::String)
}
const fn b(name: &'static str, short: Option<char>) -> Spec {
    Spec::new(name, short, Kind::Bool)
}
const fn ss(name: &'static str) -> Spec {
    Spec::new(name, None, Kind::StringSlice)
}

/// `cmd/doc.go:165-179`.
pub const DOC: &[Spec] = &[
    s("dsn", None),
    b("force", Some('f')),
    b("sort", None),
    s("config", Some('c')),
    s("er-format", Some('t')),
    b("without-er", None),
    b("adjust-table", Some('j')),
    s("when", None),
    s("base-url", Some('b')),
    b("rm-dist", None),
    ss("table"),
    ss("include"),
    ss("exclude"),
    ss("label"),
];

/// `cmd/out.go:185-197`.
pub const OUT: &[Spec] = &[
    s("dsn", None),
    b("sort", None),
    s("config", Some('c')),
    s("format", Some('t')),
    s("out", Some('o')),
    ss("table"),
    ss("include"),
    ss("exclude"),
    ss("label"),
    Spec::new("distance", None, Kind::Int),
    s("viewpoint", None),
    s("when", None),
];

/// `cmd/lint.go:115-118`.
pub const LINT: &[Spec] = &[s("dsn", None), s("config", Some('c')), s("when", None)];

/// `cmd/diff.go:170-175`.
pub const DIFF: &[Spec] = &[
    b("sort", None),
    s("config", Some('c')),
    s("er-format", Some('t')),
    b("adjust-table", Some('j')),
    s("when", None),
];

/// `cmd/coverage.go:120-124`.
pub const COVERAGE: &[Spec] = &[
    s("dsn", None),
    s("config", Some('c')),
    s("format", Some('t')),
    s("when", None),
];

/// `cmd/ls.go:130-138`.
pub const LS: &[Spec] = &[
    s("dsn", None),
    s("config", Some('c')),
    ss("table"),
    ss("include"),
    ss("exclude"),
    ss("label"),
    Spec::new("distance", None, Kind::Int),
    b("long", Some('l')),
];

/// The flags of a command, by name.
pub fn of(command: &str) -> Option<&'static [Spec]> {
    match command {
        "doc" => Some(DOC),
        "out" => Some(OUT),
        "lint" => Some(LINT),
        "diff" => Some(DIFF),
        "coverage" => Some(COVERAGE),
        "ls" => Some(LS),
        _ => None,
    }
}
