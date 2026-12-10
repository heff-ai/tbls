//! `tbls out` (`cmd/out.go`) and `tbls ls` (`cmd/ls.go`), for the data sources and formats
//! the port covers; everything else declines to the original before anything is written.

use crate::cmdutil::{Outcome, when_outcome};
use config_rs::{Config, ConfigOption};

use output_rs::Output;

use crate::answer::{Answer, Done, Fail, decline, finish};
use crate::flags::Parsed;
use crate::source::schema_from_json_or_dsn;
use crate::table;

/// The `--when` check at the top of every RunE. `Ok(None)`: go on with the command.
fn when(p: &Parsed) -> Result<Option<Done>, Fail> {
    let w = p.string("when");
    if w.is_empty() {
        return Ok(None);
    }
    match when_outcome(&w) {
        Outcome::Bool(true) => Ok(None),
        Outcome::Bool(false) => Ok(Some(Done::ok(Vec::new()))),
        Outcome::Error(m) => Err(Fail::Go(m)),
        Outcome::Unsupported(r) => decline(r),
    }
}

/// The formats `out` knows (`cmd/out.go` switch); only `json` is ported so far.
const OUT_FORMATS: &[&str] = &[
    "json", "yaml", "dot", "md", "xlsx", "plantuml", "mermaid", "png", "svg", "jpg", "config",
];

pub fn out(p: &Parsed) -> Answer {
    finish(out_inner(p))
}

fn out_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = Config::new()?;
    // loadOutArgs
    if p.args.len() > 1 {
        return Err(Fail::Go("too many arguments".into()));
    }
    let mut options = Vec::new();
    let dsn = p.string("dsn");
    if !dsn.is_empty() {
        options.push(ConfigOption::DsnUrl(dsn));
    }
    if p.bool("sort") {
        options.push(ConfigOption::Sort(true));
    }
    options.push(ConfigOption::Distance(p.int("distance")));
    let mut include = p.slice("table");
    include.extend(p.slice("include"));
    options.push(ConfigOption::Include(include));
    options.push(ConfigOption::Exclude(p.slice("exclude")));
    options.push(ConfigOption::IncludeLabels(p.slice("label")));
    if let Some(arg) = p.args.first() {
        options.push(ConfigOption::DsnUrl(arg.clone()));
    }
    c.load(&p.string("config"), &options)?;

    let mut s = schema_from_json_or_dsn(&mut c)?;
    let viewpoint = p.string("viewpoint");
    if !viewpoint.is_empty() {
        let (v, _) = s.find_viewpoint(&viewpoint)?;
        let Some(vs) = v.schema.clone() else {
            return decline("viewpoint without a schema");
        };
        s = *vs;
    }
    let format = if p.given("format") {
        p.string("format")
    } else {
        "json".to_string()
    };
    if !OUT_FORMATS.contains(&format.as_str()) {
        return Err(Fail::Go(format!("unsupported format '{format}'")));
    }
    let mut bytes = Vec::new();
    let rendered = match format.as_str() {
        "json" => {
            bytes = s.to_json_output(false);
            Ok(())
        }
        "dot" => output_rs::Dot::new(&c).output_schema(&mut bytes, &s),
        "plantuml" => output_rs::PlantUml::new(&c).output_schema(&mut bytes, &s),
        "mermaid" => output_rs::Mermaid::new(&c).output_schema(&mut bytes, &s),
        other => return decline(format!("format {other} not ported yet")),
    };
    // A template that fails while executing has already written part of its output (Go writes
    // straight to the file or stdout); the error is printed after it.
    let error = match rendered {
        Ok(()) => None,
        Err(schema_rs::Error::Go(m)) => Some(m),
        Err(schema_rs::Error::Unsupported(r)) => return decline(r),
    };
    let out_path = p.string("out");
    let mut stdout = Vec::new();
    if out_path.is_empty() {
        stdout = bytes;
    } else if let Err(e) = write_file(&out_path, &bytes) {
        // os.OpenFile(outPath, O_WRONLY|O_CREATE|O_TRUNC, 0644) fails before rendering.
        return match go_errno_text(&e) {
            // errors.WithStack(*PathError): "open <path>: <errno text>".
            Some(text) => Err(Fail::Go(format!("open {out_path}: {text}"))),
            None => decline(format!("open {out_path}: {e}")),
        };
    }
    match error {
        None => Ok(Done::ok(stdout)),
        Some(_) if crate::answer::debug() => decline("DEBUG stack traces"),
        Some(m) => {
            stdout.extend_from_slice(m.as_bytes());
            stdout.push(b'\n');
            Ok(Done { stdout, code: 1 })
        }
    }
}

/// The text of Go's `syscall.Errno` for the errors opening an output file commonly meets
/// (`zerrors_linux_amd64.go`); any other errno is not mapped.
fn go_errno_text(e: &std::io::Error) -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    match e.raw_os_error()? {
        2 => Some("no such file or directory"),
        13 => Some("permission denied"),
        20 => Some("not a directory"),
        21 => Some("is a directory"),
        _ => None,
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = e;
        None
    }
}

fn write_file(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o644);
    let mut f = opts.open(path)?;
    f.write_all(bytes)
}

pub fn ls(p: &Parsed) -> Answer {
    finish(ls_inner(p))
}

fn ls_inner(p: &Parsed) -> Result<Done, Fail> {
    let mut c = Config::new()?;
    // loadLsArgs
    let patterns = p.args.clone();
    let mut options = Vec::new();
    let dsn = p.string("dsn");
    if !dsn.is_empty() {
        options.push(ConfigOption::DsnUrl(dsn));
    }
    let mut include = p.slice("table");
    include.extend(p.slice("include"));
    options.push(ConfigOption::Include(include));
    options.push(ConfigOption::Exclude(p.slice("exclude")));
    options.push(ConfigOption::IncludeLabels(p.slice("label")));
    options.push(ConfigOption::Distance(p.int("distance")));
    c.load(&p.string("config"), &options)?;

    let s = schema_from_json_or_dsn(&mut c)?;
    let long = p.bool("long");
    // strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")
    let nl = |t: &str| t.replace("\r\n", " ").replace(['\n', '\r'], " ");
    let mut rows: Vec<Vec<String>> = Vec::new();
    if patterns.is_empty() {
        for (_, t) in s.iter_tables() {
            rows.push(if long {
                vec![t.name.clone(), t.r#type.clone(), nl(&t.comment)]
            } else {
                vec![t.name.clone()]
            });
        }
    } else {
        let mut matches = Vec::new();
        for (id, t) in s.iter_tables() {
            for pat in &patterns {
                if schema_rs::go_wildcard_match(pat, &t.name) {
                    matches.push(id);
                }
            }
        }
        if matches.is_empty() {
            // fmt.Errorf("not found: %v", patterns)
            return Err(Fail::Go(format!("not found: [{}]", patterns.join(" "))));
        }
        for id in matches {
            let t = s.table(id);
            for (_, col) in s.table_columns(id) {
                let name = format!("{}.{}", t.name, col.name);
                rows.push(if long {
                    vec![name, col.r#type.clone(), nl(&col.comment)]
                } else {
                    vec![name]
                });
            }
        }
    }
    let header: &[&str] = if long {
        &["NAME", "TYPE", "COMMENT"]
    } else {
        &[]
    };
    match table::render(header, &rows) {
        Some(text) => Ok(Done::ok(text.into_bytes())),
        None => decline("a cell needs go-runewidth widths"),
    }
}
