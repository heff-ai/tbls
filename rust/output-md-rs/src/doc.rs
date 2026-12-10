//! Port of `output/md/md.go`'s file writer `Output` and the diff functions
//! `DiffSchemas` / `DiffSchemaAndDocs`, plus the part of `cmd/doc.go` that runs after
//! `ModifySchema` (`--rm-dist`, the ER images, `Output`, `schema.json`).
//!
//! Every page is rendered in memory before the first file is touched, so an
//! [`Error::Unsupported`] is always returned before any side effect (the caller can then
//! run the Go original on a clean slate). A Go error found while rendering is replayed at
//! the point Go meets it: the files Go created before it are created, the paths Go
//! printed are printed.

use crate::difflib::unified_diff;
use crate::gofs::{self, GoEnv};
use crate::md::Md;
use config_rs::{Config, gopath};
use schema_rs::{Error, Result, Schema, viewpoint_name};
use std::io::Write;

/// The ER image writer `tbls doc` runs before the Markdown (Go `gviz.Output(s, c, force)`),
/// supplied by the caller. It must return [`Error::Unsupported`] only before any side
/// effect.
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
/// error. An `Unsupported` anywhere is returned at once.
fn render_pages(s: &Schema, md: &Md<'_>) -> Result<Vec<Page>> {
    let mut pages = Vec::new();
    let mut push = |file: String, body: Result<crate::md::Page>| -> Result<bool> {
        if let Err(Error::Unsupported(r)) = &body {
            return Err(Error::Unsupported(r.clone()));
        }
        let ok = body.as_ref().is_ok_and(|p| p.err.is_none());
        pages.push(Page { file, body });
        Ok(ok)
    };
    if !push("README.md".to_string(), md.render_schema_page(s))? {
        return Ok(pages);
    }
    for &t in &s.tables {
        let name = format!("{}.md", s.table(t).name);
        if !push(name, md.render_table_page(s, t))? {
            return Ok(pages);
        }
    }
    for (i, v) in s.viewpoints.iter().enumerate() {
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

fn write_all(f: &mut std::fs::File, path: &str, body: &str) -> Result<()> {
    f.write_all(body.as_bytes())
        .map_err(|e| Error::Unsupported(format!("write {path}: {e}")))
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
    for (i, page) in pages.into_iter().enumerate() {
        let target = gopath::join(&full_path, &page.file);
        let mut f = match gofs::create(env, &target) {
            Ok(f) => f,
            // README.md: Go's deferred `f.Close()` on the nil *os.File replaces the error
            // with os.ErrInvalid.
            Err(Error::Go(_)) if i == 0 => return Err(Error::Go("invalid argument".into())),
            Err(e) => return Err(e),
        };
        let body = page.body?;
        write_all(&mut f, &target, &body.out)?;
        if let Some(e) = body.err {
            return Err(e);
        }
        let _ = writeln!(stdout, "{}", gopath::join(doc_path, &page.file));
    }
    Ok(())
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
    let md = Md::with_east_asian(c, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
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
/// (`er` must be given when `c.need_to_generate_er_images()`, else `Unsupported`),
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
    if c.need_to_generate_er_images() && er.is_none() {
        return Err(Error::Unsupported(format!(
            "ER images ({}) need an ER image writer",
            c.er.format
        )));
    }
    let md = Md::with_east_asian(c, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    env.abs(&c.doc_path)?;
    let pages = render_pages(s, &md)?;

    if rm_dist && !c.doc_path.is_empty() && gofs::lstat_ok(env, &c.doc_path) {
        for name in gofs::read_dir_names(env, &c.doc_path)? {
            gofs::remove_all(env, &gopath::join(&c.doc_path, &name))?;
        }
    }
    if c.need_to_generate_er_images()
        && let Some(er) = er
    {
        er.output(s, c, force, stdout)?;
    }
    write_pages(s, c, force, pages, env, stdout)?;
    if !c.disable_output_schema {
        let path = c.schema_file_path();
        let mut f = gofs::create(env, &path)?;
        let _ = writeln!(stdout, "{path}");
        let json = normalized_groups(s).to_json_output(false);
        f.write_all(&json)
            .map_err(|e| Error::Unsupported(format!("write {path}: {e}")))?;
    }
    Ok(())
}

/// Append `diff 'FROM' 'TO'\n` and the unified diff when the texts differ.
fn push_diff(out: &mut Vec<u8>, a: &[u8], b: &[u8], from: &str, to: &str) {
    let text = unified_diff(a, b, from, to, 3);
    if !text.is_empty() {
        out.extend_from_slice(format!("diff '{from}' '{to}'\n").as_bytes());
        out.extend_from_slice(&text);
    }
}

/// Go `md.DiffSchemas(s, s2, c, c2)`: the text `tbls diff DSN DSN2` prints.
pub fn diff_schemas(
    s: &Schema,
    s2: &Schema,
    c: &Config,
    c2: &Config,
    env: &GoEnv,
) -> Result<Vec<u8>> {
    let md = Md::with_east_asian(c, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    let md2 = Md::with_east_asian(c2, env.east_asian).with_cwd(env.cwd.clone().map(Into::into));
    let mut diff = Vec::new();

    let a = md.render_schema(s)?;
    let b = md2.render_schema(s2)?;
    let mdsn_a = c.masked_dsn()?;
    let from = format!("tbls doc {mdsn_a}");
    let mdsn_b = c2.masked_dsn()?;
    let to = format!("tbls doc {mdsn_b}");
    push_diff(&mut diff, a.as_bytes(), b.as_bytes(), &from, &to);

    let mut diffed: Vec<&str> = Vec::new();
    for &t in &s.tables {
        let name = &s.table(t).name;
        diffed.push(name);
        let a = md.render_table(s, t)?;
        let from = format!("{mdsn_a} {name}");
        let b = match s2.find_table_by_name(name) {
            Ok(t2) => md2.render_table(s2, t2)?,
            Err(_) => String::new(),
        };
        let to = format!("{mdsn_b} {name}");
        push_diff(&mut diff, a.as_bytes(), b.as_bytes(), &from, &to);
    }
    for &t in &s2.tables {
        let name = &s2.table(t).name;
        if diffed.contains(&name.as_str()) {
            continue;
        }
        let from = format!("{mdsn_a} {name}");
        let b = md2.render_table(s2, t)?;
        let to = format!("{mdsn_b} {name}");
        push_diff(&mut diff, b"", b.as_bytes(), &from, &to);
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
    push_diff(&mut diff, &a, buf.as_bytes(), &from, &to);
    diffed.push("README.md".into());

    // tables
    for &t in &s.tables {
        let name = &s.table(t).name;
        let to = format!("{mdsn} {name}");
        let buf = md.render_table(s, t)?;
        let file = format!("{name}.md");
        let a = read(&gopath::join(&full_path, &file));
        let from = gopath::join(doc_path, &file);
        push_diff(&mut diff, &a, buf.as_bytes(), &from, &to);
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
        push_diff(&mut diff, &a, buf.as_bytes(), &from, &to);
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
