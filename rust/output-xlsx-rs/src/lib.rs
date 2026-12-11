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
//!   between two Go runs too); the port makes them the same way;
//! - the deflate streams (miniz_oxide instead of Go `compress/flate`), and so the compressed
//!   sizes and offsets in the zip records.
//!
//! Go also leaves a copy of the file in the temporary directory; see [`go_temp_files`].

pub mod excl;
pub mod fold;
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
        let sheet = w.open_sheet(self.lookup(&sheet_name))?;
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
        let sheet = w.open_sheet(&table_sheet_name(&t.name))?;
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

/// What Go does in the temporary directory (`os.TempDir()`: `$TMPDIR`, else `/tmp`) while
/// writing an xlsx, after `-o` was opened and before the bytes reach it or stdout:
/// - `excl.Create` makes `excl_<local time>...` with `os.MkdirTemp` and removes it again.
///   When that fails Go prints an error naming the random directory: `Unsupported` here.
/// - `OutputSchema` creates `tbls.xlsx<random>` with `os.CreateTemp`, has excl write the
///   workbook into it, reads it back and never removes it: the copy stays behind.
///   (When it cannot be created Go dereferences a nil file and panics: `Unsupported`.)
///
/// Call it once per `OutputSchema` with the bytes, between opening `-o` and writing.
pub fn go_temp_files(bytes: &[u8]) -> Result<()> {
    let dir = match std::env::var_os("TMPDIR") {
        Some(d) if !d.is_empty() => std::path::PathBuf::from(d),
        _ => std::path::PathBuf::from("/tmp"),
    };
    go_temp_files_in(&dir, bytes)
}

/// [`go_temp_files`] with `os.TempDir()` given.
pub fn go_temp_files_in(dir: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let unsupported = |what: &str, e: std::io::Error| {
        Error::Unsupported(format!(
            "xlsx: Go fails to {what} in {}: {e}",
            dir.display()
        ))
    };
    let mut ids = TempNames::new();
    // os.MkdirTemp(dir, "excl_"+...) then os.RemoveAll at Save.
    let mut made = None;
    for _ in 0..10_000 {
        let p = dir.join(format!("excl_{}", ids.next()));
        match std::fs::create_dir(&p) {
            Ok(()) => {
                made = Some(p);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(unsupported("create excl's directory", e)),
        }
    }
    let Some(made) = made else {
        return Err(Error::Unsupported("xlsx: no free temporary name".into()));
    };
    let _ = std::fs::remove_dir(&made);
    // os.CreateTemp("", "tbls.xlsx"): O_RDWR|O_CREATE|O_EXCL, 0600.
    for _ in 0..10_000 {
        let p = dir.join(format!("tbls.xlsx{}", ids.next()));
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&p) {
            Ok(mut f) => {
                return f
                    .write_all(bytes)
                    .map_err(|e| unsupported("write the workbook copy", e));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(unsupported("create the workbook copy", e)),
        }
    }
    Err(Error::Unsupported("xlsx: no free temporary name".into()))
}

/// Random decimal suffixes, like `os.CreateTemp`'s `strconv.FormatUint(uint64(rand.Uint32()), 10)`.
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
        go_temp_files_in(&base, b"PK").expect("temp files");
        go_temp_files_in(&base, b"PK2").expect("temp files");
        let mut names: Vec<String> = std::fs::read_dir(&base)
            .expect("read_dir")
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "{names:?}");
        for n in &names {
            let digits = n.strip_prefix("tbls.xlsx").expect("prefix");
            assert!(
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
                "{n}"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let m = std::fs::metadata(base.join(n))
                    .expect("meta")
                    .permissions()
                    .mode();
                assert_eq!(m & 0o777, 0o600);
            }
        }
        let missing = base.join("missing");
        assert!(matches!(
            go_temp_files_in(&missing, b"PK"),
            Err(Error::Unsupported(_))
        ));
        let _ = std::fs::remove_dir_all(&base);
    }
}
