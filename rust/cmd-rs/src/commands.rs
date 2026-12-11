//! `tbls out` (`cmd/out.go`) and `tbls ls` (`cmd/ls.go`), for the data sources and formats
//! the port covers; everything else declines to the original before anything is written.

use crate::cmdutil::{Outcome, when_outcome};
use config_rs::{Config, ConfigOption};

use output_rs::Output;

use crate::answer::{Answer, Done, Fail, decline, finish};
use crate::flags::Parsed;
use crate::source::{analyze, schema_from_json_or_dsn};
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
    let mut vp: Option<(schema_rs::Viewpoint, usize)> = None;
    if !viewpoint.is_empty() {
        let (v, i) = s.find_viewpoint(&viewpoint)?;
        let v = v.clone();
        let Some(vs) = v.schema.clone() else {
            return decline("viewpoint without a schema");
        };
        s = *vs;
        vp = Some((v, i));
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
        "md" => match &vp {
            // The viewpoint document (ER inlined as Mermaid) instead of the filtered schema.
            Some((v, i)) => {
                c.er.skip = false;
                c.er.format = "mermaid".to_string();
                output_md_rs::Md::new(&c).output_viewpoint(&mut bytes, *i, v)
            }
            None => {
                c.er.skip = true;
                output_md_rs::Md::new(&c).output_schema(&mut bytes, &s)
            }
        },
        "yaml" => output_yaml_rs::output_schema(&s).map(|b| bytes = b),
        "config" => output_yaml_rs::output_config(&c, &s).map(|b| bytes = b),
        "xlsx" => output_xlsx_rs::output_schema(&c, &s).map(|b| bytes = b),
        "png" | "svg" | "jpg" => {
            c.er.format.clone_from(&format);
            output_gviz_rs::Gviz::new(&c).output_schema(&mut bytes, &s)
        }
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
    if format == "xlsx" && gostdio::file_size_limited() {
        // excl's temp-file sequence failing part way (EFBIG) is not reproduced.
        return decline("xlsx with RLIMIT_FSIZE set");
    }
    if format == "xlsx" && error.is_none() {
        // Go opens `-o` first (an open error ends the command before excl runs), then excl
        // leaves its workbook copy in the temp directory, then the bytes are written.
        if !out_path.is_empty()
            && let Err(e) = open_out(&out_path)
        {
            return open_error(&out_path, &e);
        }
        output_xlsx_rs::go_temp_files(&bytes)?;
    }
    if out_path.is_empty() {
        stdout = bytes;
    } else {
        let mut f = match open_out(&out_path) {
            Ok(f) => f,
            // os.OpenFile(outPath, O_WRONLY|O_CREATE|O_TRUNC, 0644) fails before rendering.
            Err(e) => return open_error(&out_path, &e),
        };
        if let Err(e) = std::io::Write::write_all(&mut f, &bytes) {
            // The bytes before the failure stay in the file (e.g. past RLIMIT_FSIZE). yaml and
            // config print with fmt.Fprint and ignore the error; the encoder, the templates
            // and the image writer return the *PathError, which comes before a template's own
            // error later in the output.
            if !matches!(format.as_str(), "yaml" | "config") {
                if format == "xlsx" {
                    return decline(format!("write {out_path}: {e}"));
                }
                return match gosys::oserror::path_error_any("write", &out_path, &e) {
                    Ok(text) => Err(Fail::Go(text)),
                    Err(reason) => decline(reason),
                };
            }
        }
    }
    // `OutputSchema`'s write error is the command's error (`json.Encoder.Encode`, templates,
    // the image and xlsx writers), except for yaml and config, which print with `fmt.Fprint`.
    let stdout_checked = out_path.is_empty() && !matches!(format.as_str(), "yaml" | "config");
    match error {
        None => Ok(Done {
            stdout,
            stdout_checked,
            ..Done::default()
        }),
        Some(_) if crate::answer::debug() => decline("DEBUG stack traces"),
        Some(m) => {
            stdout.extend_from_slice(m.as_bytes());
            stdout.push(b'\n');
            Ok(Done {
                stdout,
                code: 1,
                stdout_checked,
            })
        }
    }
}

/// The text of Go's `syscall.Errno` for the errors opening an output file commonly meets
/// (the running OS's numbers and texts, from `gosys`; on windows only file and path not
/// found match); any other errno is not mapped.
fn go_errno_text(e: &std::io::Error) -> Option<String> {
    use gosys::errno::consts::{EACCES, EISDIR, ENOENT, ENOTDIR};
    let n = i64::from(e.raw_os_error()?);
    if [ENOENT, EACCES, ENOTDIR, EISDIR].contains(&n) {
        gosys::errno::errno_text(n)
    } else {
        None
    }
}

fn open_out(path: &str) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o644);
    opts.open(path)
}

fn open_error(out_path: &str, e: &std::io::Error) -> Result<Done, Fail> {
    match go_errno_text(e) {
        // errors.WithStack(*PathError): "open <path>: <errno text>".
        Some(text) => Err(Fail::Go(format!("open {out_path}: {text}"))),
        None => decline(format!("open {out_path}: {e}")),
    }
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
    Ok(Done::ok(table::render(header, &rows).into_bytes()))
}

/// `cmd/doc.go`: `tbls doc`. ER images are not ported yet: when the config needs them the
/// md crate declines before touching the file system.
pub fn doc(p: &Parsed) -> Answer {
    finish(doc_inner(p))
}

fn doc_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = Config::new()?;
    // loadDocArgs
    if p.args.len() > 2 {
        return Err(Fail::Go("too many arguments".into()));
    }
    let mut options = Vec::new();
    if p.bool("adjust-table") {
        options.push(ConfigOption::Adjust(true));
    }
    if p.bool("sort") {
        options.push(ConfigOption::Sort(true));
    }
    options.push(ConfigOption::ErFormat(p.string("er-format")));
    if p.bool("without-er") {
        options.push(ConfigOption::ErSkip(true));
    }
    options.push(ConfigOption::BaseUrl(p.string("base-url")));
    let mut include = p.slice("table");
    include.extend(p.slice("include"));
    options.push(ConfigOption::Include(include));
    options.push(ConfigOption::Exclude(p.slice("exclude")));
    options.push(ConfigOption::IncludeLabels(p.slice("label")));
    match p.args.as_slice() {
        [dsn, doc_path] => {
            options.push(ConfigOption::DsnUrl(dsn.clone()));
            options.push(ConfigOption::DocPath(doc_path.clone()));
        }
        [dsn] => options.push(ConfigOption::DsnUrl(dsn.clone())),
        _ => {}
    }
    let dsn = p.string("dsn");
    if !dsn.is_empty() {
        options.push(ConfigOption::DsnUrl(dsn));
    }
    c.load(&p.string("config"), &options)?;
    if gostdio::file_size_limited() {
        // How output-md-rs and output-gviz-rs meet EFBIG part way through the files is not
        // Go's (texts, which files stay): run the original.
        return decline("doc with RLIMIT_FSIZE set");
    }
    let mut s = analyze(&c)?;
    c.modify_schema(&mut s)?;
    let mut stdout = Vec::new();
    let env = output_md_rs::GoEnv::process();
    let mut gviz = GvizWriter;
    let er: Option<&mut dyn output_md_rs::ErImageWriter> = if c.need_to_generate_er_images() {
        Some(&mut gviz)
    } else {
        None
    };
    // Go prints each path as it writes the files (`fmt.Printf`): the paths are buffered, but
    // each print checks stdout first, so a broken pipe kills the process where Go's does, before
    // the files that follow.
    let result = output_md_rs::doc(
        &s,
        &c,
        p.bool("force"),
        p.bool("rm-dist"),
        er,
        &env,
        &mut gostdio::Deferred::new(gostdio::Stream::Stdout, &mut stdout),
    );
    match result {
        Ok(()) => Ok(Done::ok(stdout)),
        // Paths printed before the error stay on stdout, as Go prints them as it goes.
        Err(schema_rs::Error::Go(m)) if !crate::answer::debug() => {
            stdout.extend_from_slice(m.as_bytes());
            stdout.push(b'\n');
            Ok(Done {
                stdout,
                code: 1,
                ..Done::default()
            })
        }
        Err(schema_rs::Error::Go(_)) => decline("DEBUG stack traces"),
        Err(schema_rs::Error::Unsupported(r)) => decline(r),
    }
}

/// `gviz.Output` for `tbls doc`: every image is rendered before the first file operation,
/// so an `Unsupported` leaves nothing behind.
struct GvizWriter;

impl output_md_rs::ErImageWriter for GvizWriter {
    fn output(
        &mut self,
        s: &schema_rs::Schema,
        c: &Config,
        force: bool,
        stdout: &mut dyn std::io::Write,
    ) -> schema_rs::Result<()> {
        output_gviz_rs::output(s, c, force, stdout)
    }
}

/// `cmd/lint.go`: `tbls lint`.
pub fn lint(p: &Parsed) -> Answer {
    finish(lint_inner(p))
}

fn lint_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = Config::new()?;
    // loadLintArgs
    if p.args.len() > 2 {
        return Err(Fail::Go("too many arguments".into()));
    }
    let mut options = Vec::new();
    match p.args.as_slice() {
        [dsn, doc_path] => {
            options.push(ConfigOption::DsnUrl(dsn.clone()));
            options.push(ConfigOption::DocPath(doc_path.clone()));
        }
        [dsn] => options.push(ConfigOption::DsnUrl(dsn.clone())),
        _ => {}
    }
    let dsn = p.string("dsn");
    if !dsn.is_empty() {
        options.push(ConfigOption::DsnUrl(dsn));
    }
    c.load(&p.string("config"), &options)?;
    let mut s = analyze(&c)?;
    c.modify_schema(&mut s)?;
    // gommon/color colours only a terminal.
    let color = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let report = config_rs::lint_report(&c, &s, color)?;
    Ok(Done {
        stdout: report.stdout.into_bytes(),
        code: u8::try_from(report.exit_code).unwrap_or(1),
        ..Done::default()
    })
}

/// `cmd/diff.go`: `tbls diff`.
pub fn diff(p: &Parsed) -> Answer {
    finish(diff_inner(p))
}

fn diff_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = Config::new()?;
    let mut c2 = Some(Config::new()?);
    // loadDiffOpts
    let mut options = Vec::new();
    if p.bool("adjust-table") {
        options.push(ConfigOption::Adjust(true));
    }
    if p.bool("sort") {
        options.push(ConfigOption::Sort(true));
    }
    options.push(ConfigOption::ErFormat(p.string("er-format")));
    let config_path = p.string("config");
    let with_dsn = |dsn: &str| {
        let mut o = options.clone();
        o.push(ConfigOption::DsnUrl(dsn.to_string()));
        o
    };
    let lstat_ok = |path: &str| std::fs::symlink_metadata(path).is_ok();
    let mut doc_path = String::new();
    match p.args.as_slice() {
        [a, b] => {
            c.load(&config_path, &with_dsn(a))?;
            if lstat_ok(b) || !b.contains("://") {
                // a: dsn, b: doc path
                c2 = None;
                doc_path.clone_from(b);
            } else if let Some(c2) = c2.as_mut() {
                // a: dsn, b: dsn
                c2.load(&config_path, &with_dsn(b))?;
            }
        }
        [a] => {
            c.load(&config_path, &[])?;
            if lstat_ok(a) {
                // a: doc path, b: dsn in config
                c2 = None;
                doc_path.clone_from(a);
            } else if let Some(c2) = c2.as_mut() {
                // a: dsn in config, b: dsn
                c2.load(&config_path, &with_dsn(a))?;
            }
        }
        [] => {
            // a: doc path in config, b: dsn in config
            c.load(&config_path, &[])?;
            c2 = None;
        }
        // cobra.MaximumNArgs(2) rejects more before RunE: the original prints that.
        _ => return decline("more than two arguments"),
    }
    let mut s = analyze(&c)?;
    c.modify_schema(&mut s)?;
    let env = output_md_rs::GoEnv::process();
    let text = match c2.as_mut() {
        Some(c2) if doc_path.is_empty() => {
            let mut s2 = analyze(c2)?;
            c2.modify_schema(&mut s2)?;
            output_md_rs::diff_schemas(&s, &s2, &c, c2, &env)?
        }
        _ if !doc_path.is_empty() => output_md_rs::diff_schema_and_docs(&doc_path, &s, &c, &env)?,
        _ => output_md_rs::diff_schema_and_docs(&c.doc_path, &s, &c, &env)?,
    };
    let code = u8::from(!text.is_empty());
    Ok(Done {
        stdout: text,
        code,
        ..Done::default()
    })
}

/// `cmd/coverage.go`: `tbls coverage`.
pub fn coverage(p: &Parsed) -> Answer {
    finish(coverage_inner(p))
}

fn coverage_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = Config::new()?;
    let options = coverage_rs::load_args(&p.args, &p.string("dsn")).map_err(Fail::Go)?;
    c.load(&p.string("config"), &options)?;
    // getSchemaFromJSONorDSN runs ModifySchema on the DSN path; RunE runs it again, as Go does.
    let mut s = schema_from_json_or_dsn(&mut c)?;
    c.modify_schema(&mut s)?;
    let format = p.string("format");
    let o = coverage_rs::output(&s, &format, coverage_rs::Style::from_process());
    Ok(Done {
        stdout: o.stdout,
        code: o.code,
        // `encoder.Encode(cover)`'s error is returned; the table prints with fmt.Printf.
        stdout_checked: format == "json",
    })
}
