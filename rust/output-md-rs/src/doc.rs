//! Port of `output/md/md.go`'s file writer `Output` and the diff functions
//! `DiffSchemas` / `DiffSchemaAndDocs`, plus the part of `cmd/doc.go` that runs after
//! `ModifySchema` (`--rm-dist`, the ER images, `Output`, `schema.json`).
//!
//! Every page is rendered in memory before the first file is touched. A Go error (or a
//! recorded Go crash, `Error::Unsupported`, D7) found while rendering is replayed at the
//! point Go meets it: the files Go created before it are created, the paths Go printed are
//! printed.

use crate::gofs::{self, GoEnv};
use crate::md::Md;
use config_rs::{Config, gopath};
use schema_rs::{Error, Result, Schema, viewpoint_name};
use std::io::Write;

/// The ER image writer `tbls doc` runs before the Markdown (Go `gviz.Output(s, c, force)`),
/// supplied by the caller.
pub trait ErImageWriter {
    /// Go `gviz.Output(s, c, force)`; paths it prints go to `stdout`.
    fn output(&mut self, s: &Schema, c: &Config, force: bool, stdout: &mut dyn Write)
    -> Result<()>;
}

/// A page of the document: its file name and its rendering (Go stops at the first error;
/// a failing user template leaves its partial output in the file).
struct Page {
    file: String,
    body: Result<crate::md::Page>,
}

/// Render README.md, every table and every viewpoint, in Go's order, up to the first
/// error.
///
/// A template may change the schema in place (`.Schema.Sort`, ...): each page reads the
/// schema as it is then (`output_rs::tmpl::current`), as Go re-reads `s.Tables[i]`.
fn render_pages(s0: &Schema, md: &Md<'_>) -> Result<Vec<Page>> {
    use output_rs::tmpl::current;
    let mut pages = Vec::new();
    let mut push = |file: String, body: Result<crate::md::Page>| -> Result<bool> {
        let ok = body.as_ref().is_ok_and(|p| p.err.is_none());
        pages.push(Page { file, body });
        Ok(ok)
    };
    if !push("README.md".to_string(), md.render_schema_page(current(s0)))? {
        return Ok(pages);
    }
    for i in 0..current(s0).tables.len() {
        let s = current(s0);
        let t = s.tables[i];
        let name = format!("{}.md", s.table(t).name);
        if !push(name, md.render_table_page(s, t))? {
            return Ok(pages);
        }
    }
    for i in 0..current(s0).viewpoints.len() {
        let s = current(s0);
        let v = &s.viewpoints[i];
        let name = format!("{}.md", viewpoint_name(&v.id, i as i64));
        if !push(name, md.render_viewpoint_page(i, v))? {
            return Ok(pages);
        }
    }
    Ok(pages)
}

/// Go `outputExists`.
fn output_exists(env: &GoEnv, s: &Schema, path: &str) -> bool {
    if gofs::lstat_ok(env, &gopath::join(path, "README.md")) {
        return true;
    }
    s.tables
        .iter()
        .any(|&t| gofs::lstat_ok(env, &gopath::join(path, &format!("{}.md", s.table(t).name))))
}

fn write_all(f: &mut std::fs::File, path: &str, body: &[u8]) -> Result<()> {
    // Go's `*os.File` write error (`write <path>: <errno>`), as text/template returns it.
    f.write_all(body)
        .map_err(|e| gofs::path_error("write", path, &e))
}

/// Write the pages rendered by [`render_pages`] (the body of Go `Output` after the
/// templates).
fn write_pages(
    s: &Schema,
    c: &Config,
    force: bool,
    pages: Vec<Page>,
    env: &GoEnv,
    stdout: &mut dyn Write,
) -> Result<()> {
    let doc_path = &c.doc_path;
    let full_path = env.abs(doc_path)?;
    if !force && output_exists(env, s, &full_path) {
        return Err(Error::Go("output files already exists".into()));
    }
    gofs::mkdir_all(env, &full_path)?;
    // README.md stays open until Go's deferred `f.Close()` runs at the end of `Output`; a
    // failing close then replaces whatever `Output` returns (md.go:152-157).
    let mut readme: Option<(std::fs::File, String)> = None;
    let result = write_each_page(pages, &full_path, doc_path, env, stdout, &mut readme);
    if let Some((f, path)) = readme {
        gofs::close(f, &path)?;
    }
    result
}

/// The loop of [`write_pages`]: README.md (left open in `readme`), then every table and
/// viewpoint page, each closed with its error checked (md.go:179, :197).
fn write_each_page(
    pages: Vec<Page>,
    full_path: &str,
    doc_path: &str,
    env: &GoEnv,
    stdout: &mut dyn Write,
    readme: &mut Option<(std::fs::File, String)>,
) -> Result<()> {
    for (i, page) in pages.into_iter().enumerate() {
        let target = gopath::join(full_path, &page.file);
        let f = match gofs::create(env, &target) {
            Ok(f) => f,
            // README.md: Go's deferred `f.Close()` on the nil *os.File replaces the error
            // with os.ErrInvalid.
            Err(Error::Go(_)) if i == 0 => return Err(Error::Go("invalid argument".into())),
            Err(e) => return Err(e),
        };
        if i == 0 {
            let f = &mut readme.insert((f, target.clone())).0;
            write_page(f, &target, page.body)?;
            let _ = writeln!(stdout, "{}", gopath::join(doc_path, &page.file));
        } else {
            // On a template or write error Go ignores the close (`_ = f.Close()`).
            let mut f = f;
            write_page(&mut f, &target, page.body)?;
            let _ = writeln!(stdout, "{}", gopath::join(doc_path, &page.file));
            gofs::close(f, &target)?;
        }
    }
    Ok(())
}

/// Write one rendered page; a template error after the rendered part is returned once
/// that part is written (text/template writes as it executes).
fn write_page(f: &mut std::fs::File, target: &str, body: Result<crate::md::Page>) -> Result<()> {
    let body = body?;
    write_all(f, target, &body.bytes())?;
    if let Some(e) = body.err {
        return Err(e);
    }
    Ok(())
}

/// ADR-018: the context for a schema holding text that is not UTF-8 (escapes, see
/// `schema_rs::gostr`): a scope in which escapes are Go's bytes, file system paths that turn
/// escapes into bytes (as for an escaped run), and a stdout that prints Go's bytes (left
/// escaped in an escaped run, whose caller turns the whole stdout into bytes).
fn go_bytes_env(env: &GoEnv, s: &Schema) -> (schema_rs::gostr::Scope, GoEnv) {
    let mut e = env.clone();
    e.escaped |= s.holds_go_bytes();
    (schema_rs::gostr::Scope::new(s.holds_go_bytes()), e)
}

/// A writer that prints Go's bytes for the escapes in what is written (one `write` is one
/// whole formatted piece, so an escape is never split).
struct GoBytesOut<'a> {
    inner: &'a mut dyn Write,
    unescape: bool,
}

impl Write for GoBytesOut<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.unescape {
            self.inner
                .write_all(&schema_rs::gostr::unescape_buffer(buf.to_vec()))?;
        } else {
            self.inner.write_all(buf)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Go `md.Output(s, c, force)`: write README.md, `<table>.md` and `viewpoint-N.md` under
/// `c.doc_path`, printing each path to `stdout` as it is written.
pub fn output(
    s: &Schema,
    c: &Config,
    force: bool,
    env: &GoEnv,
    stdout: &mut dyn Write,
) -> Result<()> {
    let _run = output_rs::tmpl::Run::begin();
    let escaped_run = env.escaped;
    let (_go_bytes, env) = go_bytes_env(env, s);
    let env = &env;
    let mut out = GoBytesOut {
        inner: stdout,
        unescape: s.holds_go_bytes() && !escaped_run,
    };
    let stdout: &mut dyn Write = &mut out;
    let md = Md::with_east_asian(c, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    output_rs::tmpl::register_nil_groups(s);
    output_rs::tmpl::note_viewpoint_schemas(s);
    // Go: filepath.Abs comes first.
    env.abs(&c.doc_path)?;
    let pages = render_pages(s, &md)?;
    write_pages(s, c, force, pages, env, stdout)
}

/// Go's in-place normalization of the viewpoint groups' table names done by
/// `SeparateTablesThatAreIncludedOrNot` while the documents are written (it aliases
/// `g.Tables`): what `schema.json` then holds.
fn normalized_groups(s: &Schema) -> Schema {
    let mut out = s.clone();
    for v in out.viewpoints.iter_mut() {
        if let Some(vs) = v.schema.as_deref() {
            let vs = vs.clone();
            for g in v.groups.iter_mut() {
                vs.normalize_table_names(&mut g.tables);
            }
        }
    }
    out
}

/// `tbls doc` after `ModifySchema` (cmd/doc.go): `--rm-dist`, the ER images
/// (`er` must be given when `c.need_to_generate_er_images()`),
/// `md.Output`, then `schema.json` unless `disableOutputSchema`.
pub fn doc(
    s: &Schema,
    c: &Config,
    force: bool,
    rm_dist: bool,
    er: Option<&mut dyn ErImageWriter>,
    env: &GoEnv,
    stdout: &mut dyn Write,
) -> Result<()> {
    let _run = output_rs::tmpl::Run::begin();
    if c.need_to_generate_er_images() && er.is_none() {
        // A caller error (`tbls doc` always passes output-gviz-rs's writer).
        return Err(Error::Go(format!(
            "tbls: ER images ({}) need an ER image writer",
            c.er.format
        )));
    }
    let escaped_run = env.escaped;
    let (_go_bytes, env) = go_bytes_env(env, s);
    let env = &env;
    let mut out = GoBytesOut {
        inner: stdout,
        unescape: s.holds_go_bytes() && !escaped_run,
    };
    let stdout: &mut dyn Write = &mut out;
    let md = Md::with_east_asian(c, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    output_rs::tmpl::register_nil_groups(s);
    output_rs::tmpl::note_viewpoint_schemas(s);
    env.abs(&c.doc_path)?;

    if rm_dist && !c.doc_path.is_empty() && gofs::lstat_ok(env, &c.doc_path) {
        // Entry names are Go's bytes (escaped where they are not UTF-8): removed through an
        // escaped environment.
        let rm_env = env.bytes();
        for name in gofs::read_dir_names(env, &c.doc_path)? {
            gofs::remove_all(&rm_env, &gopath::join(&c.doc_path, &name))?;
        }
    }
    if c.need_to_generate_er_images()
        && let Some(er) = er
    {
        er.output(s, c, force, stdout)?;
    }
    // Go renders the pages after the images (a template of either may change the schema in
    // place, and reads its file then: after `--rm-dist`).
    // Go's `outputExists` runs before the first page.
    let before = output_rs::tmpl::current(s);
    let pages = render_pages(s, &md)?;
    write_pages(before, c, force, pages, env, stdout)?;
    if !c.disable_output_schema {
        let path = c.schema_file_path();
        let mut f = gofs::create(env, &path)?;
        let _ = writeln!(stdout, "{path}");
        let json = normalized_groups(output_rs::tmpl::current(s)).to_json_output(false);
        f.write_all(&json)
            .map_err(|e| gofs::path_error("write", &path, &e))?;
    }
    Ok(())
}

/// Append `diff 'FROM' 'TO'\n` and the unified diff when the texts differ.
/// Labels and rendered texts are Go's bytes (escapes inside a `schema_rs::gostr::Scope`).
fn push_diff(out: &mut Vec<u8>, a: &[u8], b: &[u8], from: &str, to: &str) {
    use schema_rs::gostr::go_bytes;
    push_diff_bytes(out, a, b, &go_bytes(from), &go_bytes(to));
}

fn push_diff_bytes(out: &mut Vec<u8>, a: &[u8], b: &[u8], from: &[u8], to: &[u8]) {
    let text = crate::difflib::unified_diff_bytes(a, b, from, to, 3);
    if !text.is_empty() {
        out.extend_from_slice(b"diff '");
        out.extend_from_slice(from);
        out.extend_from_slice(b"' '");
        out.extend_from_slice(to);
        out.extend_from_slice(b"'\n");
        out.extend_from_slice(&text);
    }
}

/// `f` inside the Go-bytes scope of `s` (ADR-018: each schema's text is read with its own
/// convention, so one holding bytes that are not UTF-8 and one holding U+10FF80..U+10FFFF
/// are both exact).
fn in_scope<T>(s: &Schema, f: impl FnOnce() -> T) -> T {
    let _scope = schema_rs::gostr::Scope::new(s.holds_go_bytes());
    f()
}

/// Go's bytes of `text` read in the scope of `s`.
fn label(s: &Schema, text: &str) -> Vec<u8> {
    in_scope(s, || schema_rs::gostr::go_bytes(text).into_owned())
}

/// Go `md.DiffSchemas(s, s2, c, c2)`: the text `tbls diff DSN DSN2` prints.
pub fn diff_schemas(
    s: &Schema,
    s2: &Schema,
    c: &Config,
    c2: &Config,
    env: &GoEnv,
) -> Result<Vec<u8>> {
    let _run = output_rs::tmpl::Run::begin();
    let md = Md::with_east_asian(c, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    let md2 = Md::with_east_asian(c2, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    let mut diff = Vec::new();

    let a = in_scope(s, || md.render_schema_bytes(s))?;
    let b = in_scope(s2, || md2.render_schema_bytes(s2))?;
    let mdsn_a = c.masked_dsn()?;
    let from = format!("tbls doc {mdsn_a}");
    let mdsn_b = c2.masked_dsn()?;
    let to = format!("tbls doc {mdsn_b}");
    push_diff_bytes(&mut diff, &a, &b, &label(s, &from), &label(s2, &to));

    let mut diffed: Vec<Vec<u8>> = Vec::new();
    for &t in &s.tables {
        let name = &s.table(t).name;
        let name_bytes = label(s, name);
        let a = in_scope(s, || md.render_table_bytes(s, t))?;
        let from = label(s, &format!("{mdsn_a} {name}"));
        // FindTableByName compares Go's bytes (normalized names).
        let b = match s2.tables.iter().copied().find(|&t2| {
            in_scope(s2, || {
                schema_rs::gostr::go_bytes(&s2.normalize_table_name(&s2.table(t2).name))
                    .into_owned()
            }) == in_scope(s, || {
                schema_rs::gostr::go_bytes(&s2.normalize_table_name(name)).into_owned()
            })
        }) {
            Some(t2) => in_scope(s2, || md2.render_table_bytes(s2, t2))?,
            None => Vec::new(),
        };
        let mut to = label(s2, &format!("{mdsn_b} "));
        to.extend_from_slice(&name_bytes);
        push_diff_bytes(&mut diff, &a, &b, &from, &to);
        diffed.push(name_bytes);
    }
    for &t in &s2.tables {
        let name = &s2.table(t).name;
        let name_bytes = label(s2, name);
        if diffed.contains(&name_bytes) {
            continue;
        }
        let mut from = label(s, &format!("{mdsn_a} "));
        from.extend_from_slice(&name_bytes);
        let b = in_scope(s2, || md2.render_table_bytes(s2, t))?;
        let to = label(s2, &format!("{mdsn_b} {name}"));
        push_diff_bytes(&mut diff, b"", &b, &from, &to);
    }
    Ok(diff)
}

/// Go `filepath.Ext` of a file name.
fn ext(name: &str) -> &str {
    match name.rfind(['.', '/']) {
        Some(i) if name.as_bytes()[i] == b'.' => &name[i..],
        _ => "",
    }
}

/// Go `filepath.Base`.
fn base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        return "/".into();
    }
    match t.rfind('/') {
        Some(i) => t[i + 1..].to_string(),
        None => t.to_string(),
    }
}

/// Go `md.DiffSchemaAndDocs(docPath, s, c)`: the text `tbls diff DSN DOC_PATH` prints.
pub fn diff_schema_and_docs(
    doc_path: &str,
    s: &Schema,
    c: &Config,
    env: &GoEnv,
) -> Result<Vec<u8>> {
    let _run = output_rs::tmpl::Run::begin();
    let (_go_bytes, env) = go_bytes_env(env, s);
    let env = &env;
    let md = Md::with_east_asian(c, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    let mut diff = Vec::new();
    let full_path = env.abs(doc_path)?;
    let mut diffed: Vec<String> = Vec::new();
    let read = |p: &str| gofs::read_file(env, p).unwrap_or_default();

    // README.md
    let buf = md.render_schema(s)?;
    let a = read(&gopath::join(&full_path, "README.md"));
    let mdsn = c.masked_dsn()?;
    let to = format!("tbls doc {mdsn}");
    let from = gopath::join(doc_path, "README.md");
    push_diff(&mut diff, &a, &schema_rs::gostr::go_bytes(&buf), &from, &to);
    diffed.push("README.md".into());

    // tables
    for &t in &s.tables {
        let name = &s.table(t).name;
        let to = format!("{mdsn} {name}");
        let buf = md.render_table(s, t)?;
        let file = format!("{name}.md");
        let a = read(&gopath::join(&full_path, &file));
        let from = gopath::join(doc_path, &file);
        push_diff(&mut diff, &a, &schema_rs::gostr::go_bytes(&buf), &from, &to);
        diffed.push(file);
    }

    // viewpoints
    for (i, v) in s.viewpoints.iter().enumerate() {
        let n = viewpoint_name(&v.id, i as i64);
        let file = format!("{n}.md");
        let to = format!("{mdsn} {n}");
        let buf = md.render_viewpoint(i, v)?;
        let a = read(&gopath::join(&full_path, &file));
        let from = gopath::join(doc_path, &file);
        push_diff(&mut diff, &a, &schema_rs::gostr::go_bytes(&buf), &from, &to);
        diffed.push(file);
    }

    for name in gofs::read_dir_names(env, &full_path)? {
        if diffed.contains(&name) {
            continue;
        }
        let e = ext(&name);
        if e != ".md" {
            continue;
        }
        let a = gofs::read_file(env, &gopath::join(&full_path, &name))?;
        let from = gopath::join(doc_path, &name);
        let to = format!("{mdsn} {}", base(&name[..name.len() - e.len()]));
        push_diff(&mut diff, &a, b"", &from, &to);
    }
    Ok(diff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_path_helpers() {
        assert_eq!(ext("a.b.md"), ".md");
        assert_eq!(ext("md"), "");
        assert_eq!(ext(".md"), ".md");
        assert_eq!(base(""), ".");
        assert_eq!(base("x"), "x");
    }
}
