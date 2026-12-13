//! `tbls out` (`cmd/out.go`) and `tbls ls` (`cmd/ls.go`), for the data sources and formats
//! the port covers; everything else declines to the original before anything is written.

use crate::cmdutil::when_outcome_bytes;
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
    // Go's bytes of the expression (an escaped run's may not be UTF-8): expr-lang reads its
    // runes, each invalid byte as U+FFFD, as tbls-expr does.
    match when_outcome_bytes(&p.bytes(&w)) {
        tbls_expr::BytesOutcome::Bool(true) => Ok(None),
        tbls_expr::BytesOutcome::Bool(false) => Ok(Some(Done::ok(Vec::new()))),
        tbls_expr::BytesOutcome::Error(m) => Err(Fail::GoBytes(m)),
        // A Go panic, recorded with godiag::crash (the front door prints it, ADR-024).
        tbls_expr::BytesOutcome::Crash(r) => decline(r),
    }
}

/// The command's answer as `printError` prints it. In an escaped run (`config_rs::argbytes`)
/// every escape in an error text stands for a byte of an argument, an environment value or
/// the working directory (or a database's text, ADR-018, the same convention), so the text
/// becomes Go's bytes.
fn finish_run(p: &Parsed, r: Result<Done, Fail>) -> Answer {
    finish(match r {
        Err(Fail::Go(m)) if p.escaped => Err(Fail::GoBytes(config_rs::argbytes::unescape(&m))),
        r => r,
    })
}

/// ADR-018: a database's text that is not UTF-8 is carried as escapes and printed by every
/// command as Go's bytes (the drivers return it instead of stopping).
fn allow_go_bytes() {
    schema_rs::gostr::allow_go_bytes(true);
}

/// `config.New()`, in escaped mode for an escaped run.
fn new_config(p: &Parsed) -> Result<Config, Fail> {
    let mut c = Config::new()?;
    if p.escaped {
        c.set_escaped();
    }
    Ok(c)
}

/// `c.Load(configPath, options...)`. In an escaped run every escape in a config error
/// stands for an argument or environment byte (config-rs declines config files and
/// variables holding one), so the message becomes Go's bytes.
fn load(c: &mut Config, config_path: &str, options: &[ConfigOption]) -> Result<(), Fail> {
    let escaped = c.escaped();
    c.load(config_path, options).map_err(|e| match e {
        schema_rs::Error::Go(m) if escaped => Fail::GoBytes(config_rs::argbytes::unescape(&m)),
        e => e.into(),
    })
}

/// The formats `out` knows (`cmd/out.go` switch); only `json` is ported so far.
const OUT_FORMATS: &[&str] = &[
    "json", "yaml", "dot", "md", "xlsx", "plantuml", "mermaid", "png", "svg", "jpg", "config",
];

pub fn out(p: &Parsed) -> Answer {
    allow_go_bytes();
    finish_run(p, out_inner(p))
}

fn out_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = new_config(p)?;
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
    load(&mut c, &p.string("config"), &options)?;

    let mut s = schema_from_json_or_dsn(&mut c)?;
    let viewpoint = p.string("viewpoint");
    let mut vp: Option<(schema_rs::Viewpoint, usize)> = None;
    if !viewpoint.is_empty() {
        let (v, i) = s.find_viewpoint(&viewpoint)?;
        let v = v.clone();
        let Some(vs) = v.schema.clone() else {
            // `s = v.Schema` is nil and the output dereferences it (Go panics, ADR-024).
            // Repair and ModifySchema set every viewpoint's schema, so this is a guard.
            return decline(godiag::crash::nil_dereference());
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
        let f = p.bytes(&format);
        return Err(Fail::GoBytes(
            [b"unsupported format '".as_slice(), &f, b"'"].concat(),
        ));
    }
    if p.escaped
        && format == "config"
        && (config_rs::argbytes::has_escapes(&c.dsn.url)
            || config_rs::argbytes::has_escapes(&c.doc_path))
    {
        // The config output prints dsn and docPath: their escapes are Go's bytes (goccy/go-yaml
        // quotes them as for a database's text, ADR-018).
        crate::gobytes::to_go_bytes(&mut s);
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
        // OUT_FORMATS was checked above (Go's `unsupported format`).
        other => unreachable_format(other),
    };
    // A template that fails while executing has already written part of its output (Go writes
    // straight to the file or stdout); the error is printed after it.
    // A Go panic while rendering (ADR-024) also leaves what was written before it.
    let mut crashed = false;
    let error = match rendered {
        Ok(()) => None,
        Err(schema_rs::Error::Go(m)) => Some(m),
        Err(schema_rs::Error::Unsupported(_)) if godiag::crash::raised() && format != "xlsx" => {
            crashed = true;
            None
        }
        Err(schema_rs::Error::Unsupported(r)) => return decline(r),
    };
    let out_path = p.string("out");
    // The OS path of `-o` and its Go text (escapes in an escaped run) for error messages.
    let out_os = if p.escaped {
        config_rs::argbytes::os_path(&out_path)
    } else {
        std::path::PathBuf::from(&out_path)
    };
    let mut stdout = Vec::new();
    if format == "xlsx" && error.is_none() {
        // Go opens `-o` first (an open error ends the command before excl runs), then excl
        // leaves its workbook copy in the temp directory, then the bytes are written.
        if !out_path.is_empty()
            && let Err(e) = open_out(&out_os)
        {
            return open_error(p, &out_path, &e);
        }
        // A temp-file error names $TMPDIR (Go's bytes, escaped by output-xlsx-rs).
        output_xlsx_rs::go_temp_files(&bytes).map_err(|e| match e {
            schema_rs::Error::Go(m) => Fail::GoBytes(schema_rs::gostr::unescape(&m).into_owned()),
            e => e.into(),
        })?;
    }
    if out_path.is_empty() {
        stdout = bytes;
    } else {
        let mut f = match open_out(&out_os) {
            Ok(f) => f,
            // os.OpenFile(outPath, O_WRONLY|O_CREATE|O_TRUNC, 0644) fails before rendering.
            Err(e) => return open_error(p, &out_path, &e),
        };
        // EPIPE on `-o /dev/stderr` with a broken stderr is this write's error in Go.
        let written = gostdio::file_writes(|| std::io::Write::write_all(&mut f, &bytes));
        // The deferred `file.Close()` (cmd/out.go:129-135) runs when RunE returns, before
        // cobra prints RunE's error; a failure is printed (printError) and exits 1 instead.
        if let Err(e) = gosys::osfile::close(f) {
            let (Ok(text) | Err(text)) = gosys::oserror::path_error_any("close", &out_path, &e);
            return Err(Fail::GoBytes(p.bytes(&text)));
        }
        if let Err(e) = written {
            // The bytes before the failure stay in the file (e.g. past RLIMIT_FSIZE). yaml and
            // config print with fmt.Fprint and ignore the error; the encoder, the templates
            // and the image writer return the *PathError, which comes before a template's own
            // error later in the output.
            // EFBIG past RLIMIT_FSIZE (SIGXFSZ is ignored, as in Go) is such an error.
            if !matches!(format.as_str(), "yaml" | "config") {
                let (Ok(text) | Err(text)) = gosys::oserror::path_error_any("write", &out_path, &e);
                return Err(Fail::GoBytes(p.bytes(&text)));
            }
        }
    }
    // `OutputSchema`'s write error is the command's error (`json.Encoder.Encode`, templates,
    // the image and xlsx writers), except for yaml and config, which print with `fmt.Fprint`.
    let stdout_checked = out_path.is_empty() && !matches!(format.as_str(), "yaml" | "config");
    if crashed {
        // The front door prints the crash after this stdout (exit 2).
        return Ok(Done {
            stdout,
            code: godiag::crash::EXIT_CODE,
            ..Done::default()
        });
    }
    match error {
        None => Ok(Done {
            stdout,
            stdout_checked,
            ..Done::default()
        }),
        Some(m) => Ok(crate::answer::print_error(
            stdout,
            &message_bytes(p, &s, &m),
            stdout_checked,
        )),
    }
}

/// An output's error text as Go's bytes: escapes are bytes in an escaped run and for a
/// schema holding a database's text that is not UTF-8 (ADR-018).
fn message_bytes(p: &Parsed, s: &schema_rs::Schema, m: &str) -> Vec<u8> {
    if p.escaped || s.holds_go_bytes() {
        schema_rs::gostr::unescape(m).into_owned()
    } else {
        m.as_bytes().to_vec()
    }
}

/// `out`'s format switch after `OUT_FORMATS` was checked: no other format reaches it.
fn unreachable_format(format: &str) -> ! {
    unreachable!("format {format} passed the OUT_FORMATS check")
}

fn open_out(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o644);
    opts.open(path)
}

fn open_error(p: &Parsed, out_path: &str, e: &std::io::Error) -> Result<Done, Fail> {
    // errors.WithStack(*PathError): "open <path>: <errno text>".
    let (Ok(text) | Err(text)) = gosys::oserror::path_error_any("open", out_path, e);
    Err(Fail::GoBytes(p.bytes(&text)))
}

pub fn ls(p: &Parsed) -> Answer {
    allow_go_bytes();
    finish_run(p, ls_inner(p))
}

fn ls_inner(p: &Parsed) -> Result<Done, Fail> {
    let mut c = new_config(p)?;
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
    load(&mut c, &p.string("config"), &options)?;

    let s = schema_from_json_or_dsn(&mut c)?;
    // ADR-018: a database's text that is not UTF-8 is Go's bytes in what is matched,
    // measured (go-runewidth) and printed.
    let _go_bytes = schema_rs::gostr::Scope::new(s.holds_go_bytes());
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
        // Go's patterns are bytes (an escaped run's that are not UTF-8 too): go-wildcard
        // compares bytes.
        let raw: Vec<Vec<u8>> = patterns.iter().map(|q| p.bytes(q)).collect();
        let mut matches = Vec::new();
        for (id, t) in s.iter_tables() {
            for pat in &raw {
                if crate::wildcard::match_bytes(pat, &schema_rs::gostr::go_bytes(&t.name)) {
                    matches.push(id);
                }
            }
        }
        if matches.is_empty() {
            // fmt.Errorf("not found: %v", patterns)
            return Err(Fail::GoBytes(
                [b"not found: [".as_slice(), &raw.join(b" ".as_slice()), b"]"].concat(),
            ));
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
    Ok(Done::ok(schema_rs::gostr::unescape_buffer(
        table::render(header, &rows).into_bytes(),
    )))
}

/// `cmd/doc.go`: `tbls doc`. ER images are not ported yet: when the config needs them the
/// md crate declines before touching the file system.
pub fn doc(p: &Parsed) -> Answer {
    allow_go_bytes();
    finish_run(p, doc_inner(p))
}

fn doc_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = new_config(p)?;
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
    load(&mut c, &p.string("config"), &options)?;
    // EFBIG past RLIMIT_FSIZE is an ordinary write error of the file being written (Go
    // ignores SIGXFSZ the same way); the outputs report it.
    let mut s = analyze(&c)?;
    c.modify_schema(&mut s)?;
    // An escaped run: the doc path may hold escapes (output-md-rs and output-gviz-rs use its
    // bytes for the file system), and what is printed (paths, fs errors) is turned back into
    // Go's bytes. A `--base-url` that is not UTF-8 is written into the documents: the outputs
    // then read every escape as Go's bytes (ADR-018).
    // A schema whose text holds a real U+10FF80..U+10FFFF (json://, other drivers) is put
    // into the same convention, so that file names and printed paths keep its bytes.
    if p.escaped
        && (config_rs::argbytes::has_escapes(&c.base_url)
            || crate::gobytes::holds_real_escape_chars(&s))
    {
        crate::gobytes::to_go_bytes(&mut s);
    }
    let mut stdout = Vec::new();
    let mut env = output_md_rs::GoEnv::process();
    env.escaped = p.escaped;
    let mut gviz = GvizWriter;
    let er: Option<&mut dyn output_md_rs::ErImageWriter> = if c.need_to_generate_er_images() {
        Some(&mut gviz)
    } else {
        None
    };
    // Go prints each path as it writes the files (`fmt.Printf`): the paths are buffered, but
    // each print checks stdout first, so a broken pipe kills the process where Go's does, before
    // the files that follow.
    // The files' writes are to files Go opens itself (EPIPE is their error, see
    // `gostdio::file_writes`); the Deferred paths still die of a broken stdout.
    let crashed_before = godiag::crash::raised();
    let result = gostdio::file_writes(|| {
        output_md_rs::doc(
            &s,
            &c,
            p.bool("force"),
            p.bool("rm-dist"),
            er,
            &env,
            &mut gostdio::Deferred::new(gostdio::Stream::Stdout, &mut stdout),
        )
    });
    if p.escaped {
        stdout = match String::from_utf8(stdout) {
            Ok(t) => config_rs::argbytes::unescape(&t),
            // Already Go's bytes (a schema holding a database's text, ADR-018).
            Err(e) => e.into_bytes(),
        };
    }
    match result {
        Ok(()) => Ok(Done::ok(stdout)),
        // Paths printed before the error stay on stdout, as Go prints them as it goes.
        Err(schema_rs::Error::Go(m)) => {
            godiag::debug::raised(&m);
            Ok(crate::answer::print_error(
                stdout,
                &message_bytes(p, &s, &m),
                false,
            ))
        }
        // A Go panic while the files are written (a user template `template.Must` rejects,
        // ADR-024): Go's first panic line and exit 2, after the paths printed so far. Go has
        // also left the files it wrote before the panic and an empty one for the page it was
        // rendering; the port checks the templates before it writes (output-md-rs renders
        // every page first, output-gviz-rs every image), so it leaves no half-written
        // document behind (a deliberate deviation, ADR-024; no fallback to Go).
        Err(schema_rs::Error::Unsupported(_)) if !crashed_before && godiag::crash::raised() => {
            Ok(Done {
                stdout,
                code: godiag::crash::EXIT_CODE,
                ..Done::default()
            })
        }
        // output-md-rs reports a failed file write (EFBIG past RLIMIT_FSIZE, a full disk) as
        // `write <path>: <io::Error>`: Go's `*PathError` is the same text with Go's errno
        // text, after the paths printed so far.
        Err(schema_rs::Error::Unsupported(r)) => match go_write_error(&r) {
            Some(m) => {
                godiag::debug::raised(&m);
                Ok(crate::answer::print_error(
                    stdout,
                    &message_bytes(p, &s, &m),
                    false,
                ))
            }
            None => decline(r),
        },
    }
}

/// `write <path>: <text> (os error N)` (a Rust `io::Error` of a file write) as Go's
/// `write <path>: <errno text>`.
fn go_write_error(r: &str) -> Option<String> {
    let rest = r.strip_prefix("write ")?;
    let open = r.rfind(" (os error ")?;
    let n: i64 = r.get(open + 11..)?.strip_suffix(')')?.parse().ok()?;
    let colon = rest.get(..open - 6)?.rfind(": ")?;
    let path = rest.get(..colon)?;
    let text = gosys::errno::errno_text(n)?;
    Some(format!("write {path}: {text}"))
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
    allow_go_bytes();
    finish_run(p, lint_inner(p))
}

fn lint_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = new_config(p)?;
    // loadLintArgs
    if p.args.len() > 2 {
        return Err(Fail::Go("too many arguments".into()));
    }
    // lint sets DocPath but never reads it.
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
    load(&mut c, &p.string("config"), &options)?;
    let mut s = analyze(&c)?;
    c.modify_schema(&mut s)?;
    // gommon/color colours only a terminal.
    let color = std::io::IsTerminal::is_terminal(&std::io::stdout());
    // ADR-018: names that are not UTF-8 are Go's bytes in the rules and the report.
    let _go_bytes = schema_rs::gostr::Scope::new(s.holds_go_bytes());
    let report = config_rs::lint_report(&c, &s, color)?;
    Ok(Done {
        stdout: schema_rs::gostr::unescape_buffer(report.stdout.into_bytes()),
        code: u8::try_from(report.exit_code).unwrap_or(1),
        ..Done::default()
    })
}

/// `cmd/diff.go`: `tbls diff`.
pub fn diff(p: &Parsed) -> Answer {
    allow_go_bytes();
    finish_run(p, diff_inner(p))
}

fn diff_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = new_config(p)?;
    let mut c2 = Some(new_config(p)?);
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
    let lstat_ok = |path: &str| {
        let os = if p.escaped {
            config_rs::argbytes::os_path(path)
        } else {
            std::path::PathBuf::from(path)
        };
        std::fs::symlink_metadata(os).is_ok()
    };
    let mut doc_path = String::new();
    match p.args.as_slice() {
        [a, b] => {
            load(&mut c, &config_path, &with_dsn(a))?;
            if lstat_ok(b) || !b.contains("://") {
                // a: dsn, b: doc path
                c2 = None;
                doc_path.clone_from(b);
            } else if let Some(c2) = c2.as_mut() {
                // a: dsn, b: dsn
                load(c2, &config_path, &with_dsn(b))?;
            }
        }
        [a] => {
            load(&mut c, &config_path, &[])?;
            if lstat_ok(a) {
                // a: doc path, b: dsn in config
                c2 = None;
                doc_path.clone_from(a);
            } else if let Some(c2) = c2.as_mut() {
                // a: dsn in config, b: dsn
                load(c2, &config_path, &with_dsn(a))?;
            }
        }
        [] => {
            // a: doc path in config, b: dsn in config
            load(&mut c, &config_path, &[])?;
            c2 = None;
        }
        // cobra.MaximumNArgs(2) (cobra-rs checks it before RunE).
        _ => unreachable!("diff takes at most two arguments"),
    }
    let mut s = analyze(&c)?;
    c.modify_schema(&mut s)?;
    let mut env = output_md_rs::GoEnv::process();
    // An escaped run: the DSNs (masked) and the doc paths are printed and walked as Go's
    // bytes; the outputs read every escape as a byte (ADR-018, one convention).
    env.escaped = p.escaped;
    if p.escaped {
        crate::gobytes::to_go_bytes(&mut s);
    }
    let text = match c2.as_mut() {
        Some(c2) if doc_path.is_empty() => {
            let mut s2 = analyze(c2)?;
            c2.modify_schema(&mut s2)?;
            if p.escaped {
                crate::gobytes::to_go_bytes(&mut s2);
            }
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
    allow_go_bytes();
    finish_run(p, coverage_inner(p))
}

fn coverage_inner(p: &Parsed) -> Result<Done, Fail> {
    if let Some(done) = when(p)? {
        return Ok(done);
    }
    let mut c = new_config(p)?;
    let options = coverage_rs::load_args(&p.args, &p.string("dsn")).map_err(Fail::Go)?;
    load(&mut c, &p.string("config"), &options)?;
    // getSchemaFromJSONorDSN runs ModifySchema on the DSN path; RunE runs it again, as Go does.
    let mut s = schema_from_json_or_dsn(&mut c)?;
    c.modify_schema(&mut s)?;
    let format = p.string("format");
    // ADR-018: names that are not UTF-8 are Go's bytes (widths, JSON, the table).
    let _go_bytes = schema_rs::gostr::Scope::new(s.holds_go_bytes());
    let o = coverage_rs::output(&s, &format, coverage_rs::Style::from_process());
    // The table is built from the escaped names; `encoding/json` already wrote Go's bytes.
    let stdout = if format == "json" {
        o.stdout
    } else {
        schema_rs::gostr::unescape_buffer(o.stdout)
    };
    Ok(Done {
        stdout,
        code: o.code,
        // `encoder.Encode(cover)`'s error is returned; the table prints with fmt.Printf.
        stdout_checked: format == "json",
        ..Done::default()
    })
}

#[cfg(test)]
mod write_error_tests {
    #[test]
    fn rust_write_errors_become_gos() {
        let n = gosys::errno::consts::EFBIG;
        let r = format!("write out/README.md: File too large (os error {n})");
        let want = format!(
            "write out/README.md: {}",
            gosys::errno::errno_text(n).unwrap_or_default()
        );
        assert_eq!(super::go_write_error(&r), Some(want));
        assert_eq!(
            super::go_write_error("ER images (svg) need an ER image writer"),
            None
        );
    }
}
