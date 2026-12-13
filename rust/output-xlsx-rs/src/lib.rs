//! Rust port of tbls `output/xlsx` (`tbls out -t xlsx`), written with the part of
//! github.com/loadoff/excl it uses ([`excl`]).
//!
//! Text that is not UTF-8 (ADR-018, a schema with `holds_go_bytes()`): shared strings keep
//! Go's raw bytes (excl's byte-level escaping), parts written through `encoding/xml` (sheet
//! names, formulas) get U+FFFD per invalid byte, and sheet-name rune counts and truncation are
//! Go's (`drivers-sqlite-rs/tests/probes/bytes_probe.py`).
//!
//! The workbook parts (`[Content_Types].xml`, `_rels/.rels`, `xl/_rels/workbook.xml.rels`,
//! `xl/sharedStrings.xml`, `xl/styles.xml`, `xl/theme/theme1.xml`, `xl/workbook.xml`,
//! `xl/worksheets/sheetN.xml`) are byte for byte what Go writes, in the same zip order and
//! with the same zip header fields, except:
//! - the relationship ids, which Go makes from the clock and a random number (they differ
//!   between two Go runs too); the port numbers them, so every run writes the same bytes
//!   (ADR-028, D15);
//! - the deflate streams (miniz_oxide instead of Go `compress/flate`), and so the compressed
//!   sizes and offsets in the zip records.
//!
//! Go also leaves a copy of the file in the temporary directory; see [`go_temp_files`].

pub mod excl;
pub mod fold;
pub mod gonorm;
pub mod goxml;
pub mod zip;

use config_rs::Config;
use schema_rs::{
    COLUMN_CHILDREN, COLUMN_COMMENT, COLUMN_EXTRA_DEF, COLUMN_OCCURRENCES, COLUMN_PARENTS,
    COLUMN_PERCENTS, Error, Result, Schema, TableId,
};

use excl::Workbook;

/// `xlsx.New(c).OutputSchema(wr, s)`: the bytes Go writes to `wr`.
pub fn output_schema(c: &Config, s: &Schema) -> Result<Vec<u8>> {
    let _go_bytes = schema_rs::gostr::Scope::new(s.holds_go_bytes());
    let x = Xlsx { c, s };
    let mut w = Workbook::create();
    x.create_schema_sheet(&mut w)?;
    for &t in &s.tables {
        x.create_table_sheet(&mut w, t)?;
    }
    w.save()
}

/// `xlsx.New(c).OutputTable(wr, t)`.
pub fn output_table(c: &Config, s: &Schema, t: TableId) -> Result<Vec<u8>> {
    let _go_bytes = schema_rs::gostr::Scope::new(s.holds_go_bytes());
    let x = Xlsx { c, s };
    let mut w = Workbook::create();
    x.create_table_sheet(&mut w, t)?;
    w.save()
}

struct Xlsx<'a> {
    c: &'a Config,
    s: &'a Schema,
}

/// Go `utf8.RuneCountInString` (Go's bytes, ADR-018).
fn runes(s: &str) -> usize {
    schema_rs::gostr::go_rune_count(s)
}

/// `tableSheetName`: Excel limits sheet names to 31 characters (`string([]rune(name)[:31])`:
/// a byte that is not UTF-8 becomes U+FFFD).
pub fn table_sheet_name(name: &str) -> String {
    if runes(name) > 31 {
        let mut out = String::new();
        for ch in schema_rs::gostr::go_runes(name).into_iter().take(31) {
            if schema_rs::gostr::active() && schema_rs::gostr::is_escape(ch) {
                let mut b = [0u8; 4];
                out.push_str(&schema_rs::gostr::from_go_bytes(
                    ch.encode_utf8(&mut b).as_bytes(),
                ));
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        name.to_string()
    }
}

/// `excelString`.
fn excel_string(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// `hyperlinkToSheet`.
pub fn hyperlink_to_sheet(sheet_name: &str, display: &str) -> String {
    let r = format!("#'{}'!A1", sheet_name.replace('\'', "''"));
    format!("HYPERLINK({},{})", excel_string(&r), excel_string(display))
}

/// Go `fmt.Sprintf("%.1f", f)`.
fn go_percent(f: f64) -> String {
    if f.is_nan() {
        "NaN".into()
    } else if f.is_infinite() {
        if f > 0.0 {
            "+Inf".into()
        } else {
            "-Inf".into()
        }
    } else {
        format!("{f:.1}")
    }
}

impl Xlsx<'_> {
    fn lookup<'b>(&'b self, k: &'b str) -> &'b str {
        self.c.merged_dict.lookup(k)
    }

    fn set_header(&self, w: &mut Workbook, sheet: usize, row: usize, values: &[String]) {
        for (i, v) in values.iter().enumerate() {
            w.set_col_width(sheet, 10.0, i64::try_from(i + 1).unwrap_or(i64::MAX));
            let r = string_with_border(w, sheet, row, i + 1, v);
            w.set_bold(r);
        }
    }

    fn create_schema_sheet(&self, w: &mut Workbook) -> Result<()> {
        let s = self.s;
        let mut sheet_name = format!("{} {}", self.lookup("Tables of"), s.name);
        if runes(self.lookup(&sheet_name)) > 31 {
            sheet_name = "Tables".to_string();
        }
        let sheet = w.open_sheet(self.lookup(&sheet_name));
        let r = w.set_string(sheet, 1, 1, &s.name);
        w.set_bold(r);
        let r = w.set_string(sheet, 3, 1, self.lookup("Tables"));
        w.set_bold(r);
        let header: Vec<String> = ["Name", "Columns", "Comment", "Type"]
            .iter()
            .map(|k| self.lookup(k).to_string())
            .collect();
        self.set_header(w, sheet, 4, &header);
        let n = 5;
        for (i, &tid) in s.tables.iter().enumerate() {
            let t = s.table(tid);
            let r = w.set_formula(
                sheet,
                n + i,
                1,
                &hyperlink_to_sheet(&table_sheet_name(&t.name), &t.name),
            );
            w.set_thin_border(r);
            let r = w.set_number(
                sheet,
                n + i,
                2,
                i64::try_from(t.columns.len()).unwrap_or(i64::MAX),
            );
            w.set_thin_border(r);
            string_with_border(w, sheet, n + i, 3, &t.comment);
            string_with_border(w, sheet, n + i, 4, &t.r#type);
        }
        w.close_sheet(sheet);
        Ok(())
    }

    fn create_table_sheet(&self, w: &mut Workbook, tid: TableId) -> Result<()> {
        let s = self.s;
        let t = s.table(tid);
        let sheet = w.open_sheet(&table_sheet_name(&t.name));
        let r = w.set_string(sheet, 1, 1, &t.name);
        w.set_bold(r);
        w.set_string(sheet, 2, 1, &t.comment);
        let r = w.set_string(sheet, 4, 1, self.lookup("Columns"));
        w.set_bold(r);
        let mut column_values: Vec<String> = ["Name", "Type", "Default", "Nullable"]
            .iter()
            .map(|k| self.lookup(k).to_string())
            .collect();
        let hide = &self.c.format.hide_columns_without_values;
        let show = |name: &str| s.show_column(tid, name, hide);
        let optional = [
            (COLUMN_EXTRA_DEF, "Extra Definition"),
            (COLUMN_OCCURRENCES, "Occurrences"),
            (COLUMN_PERCENTS, "Percents"),
            (COLUMN_CHILDREN, "Children"),
            (COLUMN_PARENTS, "Parents"),
            (COLUMN_COMMENT, "Comment"),
        ];
        let shown: Vec<bool> = optional.iter().map(|(c, _)| show(c)).collect();
        for ((_, label), &on) in optional.iter().zip(&shown) {
            if on {
                column_values.push(self.lookup(label).to_string());
            }
        }
        self.set_header(w, sheet, 5, &column_values);
        let r0 = 6;
        for (i, &cid) in t.columns.iter().enumerate() {
            let c = s.column(cid);
            let row = r0 + i;
            string_with_border(w, sheet, row, 1, &c.name);
            string_with_border(w, sheet, row, 2, &c.r#type);
            string_with_border(w, sheet, row, 3, c.default.as_deref().unwrap_or(""));
            string_with_border(w, sheet, row, 4, if c.nullable { "true" } else { "false" });
            // `child.Table.Name` / `parent.ParentTable.Name` of a nil table (a foreign key
            // of a table the driver did not analyze, Databricks): Go's nil pointer
            // dereference (ADR-024).
            let nils = s.nil_elements();
            if c.child_relations
                .iter()
                .any(|&r| nils.relation_side_nil(r, false))
                || c.parent_relations
                    .iter()
                    .any(|&r| nils.relation_side_nil(r, true))
            {
                return Err(Error::Unsupported(godiag::crash::nil_dereference()));
            }
            let children: Vec<&str> = c
                .child_relations
                .iter()
                .map(|&rid| s.table(s.relation(rid).table).name.as_str())
                .collect();
            let parents: Vec<&str> = c
                .parent_relations
                .iter()
                .map(|&rid| s.table(s.relation(rid).parent_table).name.as_str())
                .collect();
            let values = [
                c.extra_def.clone(),
                c.occurrences.unwrap_or(0).to_string(),
                go_percent(c.percents.unwrap_or(0.0)),
                children.join("\n"),
                parents.join("\n"),
                c.comment.clone(),
            ];
            let mut ci = 5;
            for (v, &on) in values.iter().zip(&shown) {
                if on {
                    string_with_border(w, sheet, row, ci, v);
                    ci += 1;
                }
            }
        }
        let mut r = r0 + t.columns.len();

        if !t.constraints.is_empty() {
            r += 1;
            let rc = w.set_string(sheet, r, 1, self.lookup("Constraints"));
            w.set_bold(rc);
            r += 1;
            let header: Vec<String> = ["Name", "Type", "Definition"]
                .iter()
                .map(|k| self.lookup(k).to_string())
                .collect();
            self.set_header(w, sheet, r, &header);
            r += 1;
            for (i, c) in t.constraints.iter().enumerate() {
                string_with_border(w, sheet, r + i, 1, &c.name);
                string_with_border(w, sheet, r + i, 2, &c.r#type);
                string_with_border(w, sheet, r + i, 3, &c.def);
            }
        }
        r += t.constraints.len();

        if !t.indexes.is_empty() {
            r += 1;
            let rc = w.set_string(sheet, r, 1, self.lookup("Indexes"));
            w.set_bold(rc);
            r += 1;
            let header: Vec<String> = ["Name", "Definition"]
                .iter()
                .map(|k| self.lookup(k).to_string())
                .collect();
            self.set_header(w, sheet, r, &header);
            r += 1;
            for (i, idx) in t.indexes.iter().enumerate() {
                string_with_border(w, sheet, r + i, 1, &idx.name);
                string_with_border(w, sheet, r + i, 2, &idx.def);
            }
        }
        r += t.indexes.len();

        if !t.triggers.is_empty() {
            r += 1;
            let rc = w.set_string(sheet, r, 1, self.lookup("Triggers"));
            w.set_bold(rc);
            r += 1;
            let header: Vec<String> = ["Name", "Definition"]
                .iter()
                .map(|k| self.lookup(k).to_string())
                .collect();
            self.set_header(w, sheet, r, &header);
            r += 1;
            for (i, trg) in t.triggers.iter().enumerate() {
                if self
                    .s
                    .nil_elements()
                    .table_triggers
                    .get(&tid)
                    .is_some_and(|n| n.contains(&i))
                {
                    // `trg.Name` of a nil *Trigger (D7).
                    return Err(Error::Unsupported(godiag::crash::nil_dereference()));
                }
                string_with_border(w, sheet, r + i, 1, &trg.name);
                string_with_border(w, sheet, r + i, 2, &trg.def);
            }
        }
        w.close_sheet(sheet);
        Ok(())
    }
}

fn string_with_border(
    w: &mut Workbook,
    sheet: usize,
    row: usize,
    col: usize,
    v: &str,
) -> excl::CellRef {
    let r = w.set_string(sheet, row, col, v);
    w.set_thin_border(r);
    r
}

/// What Go does in the temporary directory (`os.TempDir()`) while writing an xlsx, after
/// `-o` was opened and before the bytes reach it or stdout:
/// - `excl.Create` makes a directory with `os.MkdirTemp` and removes it again. Where that
///   fails Go's error ends the command (exit 1): `stat <dir>: ...` when the directory is
///   missing, else `mkdir <dir>/excl_<clock><random>: ...`. The port makes `excl_1`,
///   `excl_2`, ... (the first free name), so its message names a fixed path (ADR-028).
/// - `OutputSchema` creates `tbls.xlsx<random>` with `os.CreateTemp`, has excl write the
///   workbook into it, reads it back and never removes it: Go leaves a copy of the schema
///   in the temporary directory. The port creates and writes it the same way (so the same
///   failures happen) and then removes it: a deliberate deviation (privacy, ADR-019 style;
///   README "Deviations"). When it cannot be created Go dereferences a nil `*os.File`: the
///   port records that crash (`panic: runtime error: invalid memory address or nil pointer
///   dereference`, exit 2; ADR-024). When writing the copy fails
///   (the directory is full) Go has already failed staging the parts there (exit 1): the
///   port returns `write <dir>/tbls.xlsx<random>: <errno text>` and removes the partial copy
///   (ADR-028).
/// - Go's workbook depends on the temporary directory in ways the port does not reproduce
///   (ADR-028): with `os.TempDir()` not in clean form (`./tmp`, `/tmp//`, `/a/../tmp`, `.`)
///   excl names every zip member with the staging path; when createZip cannot open or write
///   a staged part (too many open files, a full disk after staging) it prints the error on
///   stdout and writes a workbook without it. The port's workbook never depends on it.
///
/// Call it once per `OutputSchema` with the bytes, between opening `-o` and writing.
pub fn go_temp_files(bytes: &[u8]) -> Result<()> {
    go_temp_files_in(&go_temp_dir(), bytes)
}

/// Go's `os.TempDir()`: `$TMPDIR`, else `/tmp` (on Windows `GetTempPath2`, without a
/// trailing separator unless it is a drive root).
pub fn go_temp_dir() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let d = std::env::temp_dir();
        let s = d.to_string_lossy().to_string();
        if s.len() > 3 && s.ends_with('\\') && !s.ends_with(":\\") {
            return std::path::PathBuf::from(&s[..s.len() - 1]);
        }
        d
    }
    #[cfg(not(windows))]
    match std::env::var_os("TMPDIR") {
        Some(d) if !d.is_empty() => std::path::PathBuf::from(d),
        _ => std::path::PathBuf::from("/tmp"),
    }
}

/// [`go_temp_files`] with `os.TempDir()` given.
pub fn go_temp_files_in(dir: &std::path::Path, bytes: &[u8]) -> Result<()> {
    temp_files(dir, bytes, &mut |p| {
        create_temp(p).map(|f| Box::new(f) as Box<dyn std::io::Write>)
    })
}

/// `os.MkdirTemp`'s `Mkdir(name, 0700)`.
fn make_dir(p: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(p)
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(p)
    }
}

/// `os.CreateTemp`'s open: `O_RDWR|O_CREATE|O_EXCL`, mode 0600.
fn create_temp(p: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(p)
}

/// Go's `joinPath(dir, name)` as text, for error messages.
fn join_text(dir: &str, name: &str) -> String {
    let sep = std::path::MAIN_SEPARATOR;
    if dir.ends_with(sep) || (cfg!(windows) && dir.ends_with('/')) {
        format!("{dir}{name}")
    } else {
        format!("{dir}{sep}{name}")
    }
}

/// The temp-file sequence with the copy's create function given (tests inject failures).
fn temp_files(
    dir: &std::path::Path,
    bytes: &[u8],
    create: &mut dyn FnMut(&std::path::Path) -> std::io::Result<Box<dyn std::io::Write>>,
) -> Result<()> {
    // Error texts name the directory as Go prints it: Go's bytes, escaped where they are
    // not UTF-8 (`schema_rs::gostr`; cmd-rs prints them as bytes).
    let dir_text = || -> Result<String> { Ok(dir_go_text(dir)) };
    // An errno without a Go text (none on the platforms tbls ships for) gets the Rust text:
    // both fail on the same call, so the meaning and the exit code are kept.
    let go_error = |op: &str, path: &str, e: &std::io::Error| {
        Error::Go(gosys::oserror::path_error_any(op, path, e).unwrap_or_else(|text| text))
    };
    // excl.Create: os.MkdirTemp(dir, "excl_"+...), removed again by Save.
    let mut made = None;
    for n in 1..=10_000u32 {
        let name = format!("excl_{n}");
        let p = dir.join(&name);
        match make_dir(&p) {
            Ok(()) => {
                made = Some(p);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                let d = dir_text()?;
                if e.kind() == std::io::ErrorKind::NotFound
                    && let Err(se) = std::fs::metadata(dir)
                    && se.kind() == std::io::ErrorKind::NotFound
                {
                    return Err(go_error("stat", &d, &se));
                }
                return Err(go_error("mkdir", &join_text(&d, &name), &e));
            }
        }
    }
    let Some(made) = made else {
        // MkdirTemp gives up after 10,000 names that exist.
        let d = dir_text()?;
        return Err(Error::Go(gosys::oserror::path_error_text(
            "mkdirtemp",
            &join_text(&d, "excl_*"),
            "file already exists",
        )));
    };
    let _ = std::fs::remove_dir(&made);
    // os.CreateTemp("", "tbls.xlsx").
    let mut ids = TempNames::new();
    for _ in 0..10_000 {
        let name = format!("tbls.xlsx{}", ids.next());
        let p = dir.join(&name);
        match create(&p) {
            Ok(mut f) => {
                use std::io::Write as _;
                let written = f.write_all(bytes);
                drop(f);
                // The copy could not be written (the temporary directory is full, ...). Go
                // stages every part uncompressed in the temporary directory before it writes
                // the copy, so it has already failed there (exit 1, e.g. `write
                // <dir>/excl_.../xl/worksheets/sheet1.xml.tmp: no space left on device`);
                // the port fails too, naming the file it could not write, and removes the
                // partial copy (ADR-028).
                // Go leaves the copy behind; the port does not (privacy, see above).
                let _ = std::fs::remove_file(&p);
                if let Err(e) = written {
                    let d = dir_text()?;
                    return Err(go_error("write", &join_text(&d, &name), &e));
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => break,
        }
    }
    // tf is nil: tf.Name() dereferences it.
    Err(Error::Unsupported(godiag::crash::nil_dereference()))
}

/// `os.TempDir()` as Go prints it in an error: its bytes, escaped where they are not UTF-8.
fn dir_go_text(dir: &std::path::Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        schema_rs::gostr::from_go_bytes(dir.as_os_str().as_bytes()).into_owned()
    }
    #[cfg(not(unix))]
    {
        dir.to_string_lossy().into_owned()
    }
}

/// Random decimal suffixes, like `os.CreateTemp`'s `strconv.FormatUint(uint64(rand.Uint32()), 10)`
/// (the copy is a file in a shared directory: its name stays unpredictable).
struct TempNames {
    state: std::collections::hash_map::RandomState,
    n: u64,
}

impl TempNames {
    fn new() -> Self {
        TempNames {
            state: std::collections::hash_map::RandomState::new(),
            n: 0,
        }
    }

    fn next(&mut self) -> u32 {
        use std::hash::BuildHasher;
        self.n += 1;
        (self.state.hash_one(self.n) >> 32) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(
            hyperlink_to_sheet("it's", "a\"b"),
            "HYPERLINK(\"#'it''s'!A1\",\"a\"\"b\")"
        );
        assert_eq!(table_sheet_name(&"あ".repeat(40)).chars().count(), 31);
        assert_eq!(go_percent(f64::INFINITY), "+Inf");
        assert_eq!(go_percent(0.25), "0.2");
    }

    #[test]
    fn temp_files_like_go() {
        let base = std::env::temp_dir().join(format!("output-xlsx-rs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("mkdir");
        // The copy is created as Go creates it (name, 0600, the workbook's bytes) and
        // removed again (Go leaves it behind; privacy deviation).
        let mut seen = Vec::new();
        for bytes in [&b"PK"[..], b"PK2"] {
            let mut create = |p: &std::path::Path| -> std::io::Result<Box<dyn std::io::Write>> {
                let f = create_temp(p)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let m = std::fs::metadata(p).expect("meta").permissions().mode();
                    assert_eq!(m & 0o777, 0o600);
                }
                seen.push(p.to_path_buf());
                Ok(Box::new(f))
            };
            temp_files(&base, bytes, &mut create).expect("temp files");
        }
        assert_eq!(seen.len(), 2);
        for p in &seen {
            let n = p.file_name().expect("name").to_string_lossy().to_string();
            let digits = n.strip_prefix("tbls.xlsx").expect("prefix");
            assert!(
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
                "{n}"
            );
            assert!(!p.exists(), "the copy is left behind: {}", p.display());
        }
        go_temp_files_in(&base, b"PK3").expect("temp files");
        assert_eq!(std::fs::read_dir(&base).expect("read_dir").count(), 0);
        // Go: `stat <dir>: no such file or directory` (exit 1).
        let missing = base.join("missing");
        match go_temp_files_in(&missing, b"PK") {
            Err(Error::Go(m)) => assert_eq!(
                m,
                format!("stat {}: no such file or directory", missing.display())
            ),
            other => panic!("{other:?}"),
        }
        // Go: `mkdir <dir>/excl_<clock><random>: not a directory`; the port's name is fixed.
        #[cfg(unix)]
        {
            let file = base.join("afile");
            std::fs::write(&file, b"").expect("file");
            match go_temp_files_in(&file, b"PK") {
                Err(Error::Go(m)) => assert_eq!(
                    m,
                    format!("mkdir {}/excl_1: not a directory", file.display())
                ),
                other => panic!("{other:?}"),
            }
        }
        // A copy that cannot be created: Go's nil *os.File dereference (ADR-024).
        let failing = |_: &std::path::Path| -> std::io::Result<Box<dyn std::io::Write>> {
            Err(std::io::Error::other("no space"))
        };
        let r = temp_files(&base, b"PK", &mut { failing });
        assert!(matches!(r, Err(Error::Unsupported(_))), "{r:?}");
        let crash = godiag::crash::take().expect("crash recorded");
        assert_eq!(
            crash.first_line(),
            "panic: runtime error: invalid memory address or nil pointer dereference"
        );
        // Writing the copy fails (the directory is full): Go failed staging the parts there
        // already (exit 1); the port names the copy, exit 1, and removes the partial copy.
        #[cfg(unix)]
        {
            struct Full;
            impl std::io::Write for Full {
                fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                    Err(std::io::Error::from_raw_os_error(28)) // ENOSPC (Linux and macOS)
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            let mut tried = None;
            let mut full = |p: &std::path::Path| -> std::io::Result<Box<dyn std::io::Write>> {
                std::fs::write(p, b"P").expect("partial copy");
                tried = Some(p.to_path_buf());
                Ok(Box::new(Full))
            };
            match temp_files(&base, b"PK", &mut full) {
                Err(Error::Go(m)) => {
                    let p = tried.expect("copy created");
                    assert_eq!(m, format!("write {}: no space left on device", p.display()));
                    assert!(!p.exists(), "partial copy left behind");
                }
                other => panic!("{other:?}"),
            }
            assert!(godiag::crash::take().is_none());
            // An errno without a Go text keeps the Rust text instead of declining.
            let odd = |_: &std::path::Path| -> std::io::Result<Box<dyn std::io::Write>> {
                struct Odd;
                impl std::io::Write for Odd {
                    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                        Err(std::io::Error::other("odd failure"))
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                Ok(Box::new(Odd))
            };
            match temp_files(&base, b"PK", &mut { odd }) {
                Err(Error::Go(m)) => assert!(
                    m.starts_with("write ") && m.ends_with(": odd failure"),
                    "{m}"
                ),
                other => panic!("{other:?}"),
            }
        }
        // A temporary directory named in a form that is not clean (`./x`, `x//`, `a/../x`):
        // Go's members then carry the staging path (a broken workbook); the port's copy is
        // the workbook itself (ADR-028).
        #[cfg(unix)]
        {
            let unclean = base.join(".").join("sub").join("..").join("");
            std::fs::create_dir_all(base.join("sub")).expect("sub");
            let before: Vec<_> = std::fs::read_dir(&base)
                .expect("ls")
                .flatten()
                .map(|e| e.file_name())
                .collect();
            let mut copy = None;
            let mut create = |p: &std::path::Path| -> std::io::Result<Box<dyn std::io::Write>> {
                copy = Some(p.to_path_buf());
                Ok(Box::new(create_temp(p)?))
            };
            temp_files(&unclean, b"PK-unclean", &mut create).expect("temp files");
            assert!(copy.is_some_and(|p| !p.exists()));
            let after: Vec<_> = std::fs::read_dir(&base)
                .expect("ls")
                .flatten()
                .map(|e| e.file_name())
                .collect();
            assert_eq!(before, after);
        }
        // A temporary directory whose name is not UTF-8: Go's bytes in the error, escaped.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let mut b = base.as_os_str().as_bytes().to_vec();
            b.extend_from_slice(b"/x\xff");
            let missing = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&b));
            match go_temp_files_in(&missing, b"PK") {
                Err(Error::Go(m)) => {
                    let mut want = b"stat ".to_vec();
                    want.extend_from_slice(&b);
                    want.extend_from_slice(b": no such file or directory");
                    assert_eq!(schema_rs::gostr::unescape(&m).into_owned(), want);
                }
                other => panic!("{other:?}"),
            }
        }
        // The excl_ directories are gone again.
        assert!(!base.join("excl_1").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
