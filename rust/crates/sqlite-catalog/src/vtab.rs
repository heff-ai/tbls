//! Virtual tables: what each module's xConnect passes to `sqlite3_declare_vtab` (ported from
//! fts3.c, fts3_aux.c, fts3_tokenize_vtab.c, fts5_config.c, fts5_vocab.c and rtree.c of SQLite
//! 3.54.1), the checks xConnect makes before it succeeds, and `vtabCallConstructor`'s handling
//! of HIDDEN. A constructor error is reported with the module's message where the port is
//! exact; any other failure path is `Unsupported`.

use crate::Error;
use crate::file::Value;
use crate::parser::{Parser, Stmt};
use crate::schema::{Column, Schema, TabKind, Table, build_table, stricmp};
use crate::token::get_token;

/// Reads the rows of an ordinary table (needed by fts5 and rtree connections).
pub trait RowReader {
    /// All rows of `table` as column values in table order (the INTEGER PRIMARY KEY column
    /// holds the rowid), with the rowid.
    fn rows(&self, table: &Table) -> Result<Vec<(i64, Vec<Value>)>, Error>;
    /// The result column names of `SELECT * FROM 'main'.'<table>'` for a view or a virtual
    /// table (what `sqlite3_column_name` gives), or the error preparing it reports.
    fn select_star(&self, table: &Table) -> Result<Vec<String>, Error>;
    /// Run `SELECT <cols> FROM 'main'.'<table>'` over a view or virtual table: None when the
    /// statement fails (to prepare or to run), else its rows and whether their order is the
    /// one SQLite must produce. `Unsupported` when the result cannot be known to be SQLite's.
    fn query(&self, table: &Table, cols: &[&str]) -> Result<Option<QueryRows>, Error>;
}

/// The rows of a statement run inside a module constructor.
#[derive(Debug, Clone)]
pub struct QueryRows {
    pub rows: Vec<Vec<Value>>,
    /// The order of `rows` is the one SQLite must produce.
    pub ordered: bool,
    /// Otherwise, when known: every order SQLite's query planner may produce (permutations of
    /// `rows`).
    pub alts: Vec<Vec<usize>>,
}

/// What this crate cannot do inside a module constructor: read rows of a view or virtual
/// table that a module's shadow or content table was replaced with (SQLite runs a query; this
/// crate has no SQL engine). See the feature-parity ledger (P4).
fn unsupported(module: &str, why: impl std::fmt::Display) -> Error {
    Error::Unsupported(format!("virtual table module {module}: {why}"))
}

/// The column `name` of an ordinary table (`Some(Some(i))`), its rowid (`Some(None)`, when no
/// column has that name), or None (`no such column`).
fn col_or_rowid(t: &Table, name: &str) -> Option<Option<usize>> {
    match t.col_index(name) {
        Some(i) => Some(Some(i)),
        None if t.visible_rowid() && crate::schema::is_rowid(name) => Some(None),
        None => None,
    }
}

/// `sqlite3_value_int`: `sqlite3VdbeIntValue` truncated to 32 bits (REAL through
/// `sqlite3RealToI64`, TEXT and BLOB through `sqlite3Atoi64`: the leading integer only).
fn value_int(v: &Value) -> i64 {
    let wide = match v {
        Value::Null => 0,
        Value::Integer(i) => *i,
        Value::Real(f) => crate::eval::value::real_to_i64(*f),
        Value::Text(t) => crate::eval::value::atoi64(&crate::text::to_go_bytes(t)).1,
        Value::Blob(b) => crate::eval::value::atoi64(b).1,
    };
    i64::from(wide as i32)
}

/// `vtabCallConstructor` when the module set no message.
fn ctor_failed(table: &str) -> Error {
    module_error(format!("vtable constructor failed: {table}"))
}

fn module_error(msg: impl Into<String>) -> Error {
    Error::Sqlite(msg.into())
}

/// `%Q`: single-quoted with quotes doubled.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The columns of virtual table `tab` (module `module`, arguments `args`), or the error
/// `PRAGMA table_xinfo` reports for it.
pub fn connect(
    schema: &Schema,
    tab: &Table,
    module: &str,
    args: &[String],
    reader: &dyn RowReader,
) -> Result<Vec<Column>, Error> {
    let lower = module.to_ascii_lowercase();
    let decl = match lower.as_str() {
        "fts3" | "fts4" => fts3(schema, &tab.name, module, args, reader)?,
        "fts4aux" => fts4aux(args)?,
        "fts5" => fts5(schema, &tab.name, args, reader)?,
        "fts5vocab" => fts5vocab(args)?,
        "rtree" | "rtree_i32" => rtree(schema, &tab.name, args, lower == "rtree_i32", reader)?,
        "fts3tokenize" => {
            fts3tokenize(&tab.name, args)?;
            "CREATE TABLE x(input, token, start, end, position)".to_string()
        }
        // Eponymous-only modules (no xCreate) cannot back a declared virtual table.
        m if m.starts_with("pragma_")
            || matches!(m, "json_each" | "json_tree" | "jsonb_each" | "jsonb_tree") =>
        {
            return Err(module_error(format!("no such module: {module}")));
        }
        _ => return Err(module_error(format!("no such module: {module}"))),
    };
    match lower.as_str() {
        "fts3" | "fts4" | "fts5" => declare_module(module, &tab.name, &decl, true),
        // rtree declared its table already (and checked it).
        _ => declare(module, &decl),
    }
}

/// The pragmas of the Go build that are eponymous table-valued functions (`pragma_<name>`):
/// those with `PragFlg_Result0` or `PragFlg_Result1` in `aPragmaName`, with their result
/// columns (`pragCName`), whether they take an argument (`PragFlg_Result1`: hidden column
/// `arg`) and a schema (`PragFlg_SchemaOpt` / `PragFlg_SchemaReq`: hidden column `schema`).
/// Generated from the amalgamation of go-sqlite3 v1.14.53 and checked against
/// `PRAGMA table_xinfo(pragma_<name>)` of that build for every name of `pragma_pragma_list`.
const PRAGMA_TVFS: &[(&str, &[&str], bool, bool)] = &[
    ("analysis_limit", &["analysis_limit"], false, false),
    ("application_id", &["application_id"], false, false),
    ("auto_vacuum", &["auto_vacuum"], false, true),
    ("automatic_index", &["automatic_index"], false, false),
    ("busy_timeout", &["timeout"], false, false),
    ("cache_size", &["cache_size"], false, true),
    ("cache_spill", &["cache_spill"], false, true),
    ("cell_size_check", &["cell_size_check"], false, false),
    (
        "checkpoint_fullfsync",
        &["checkpoint_fullfsync"],
        false,
        false,
    ),
    ("collation_list", &["seq", "name"], false, false),
    ("compile_options", &["compile_options"], false, false),
    ("count_changes", &["count_changes"], false, false),
    ("data_version", &["data_version"], false, false),
    ("database_list", &["seq", "name", "file"], false, false),
    ("defer_foreign_keys", &["defer_foreign_keys"], false, false),
    (
        "empty_result_callbacks",
        &["empty_result_callbacks"],
        false,
        false,
    ),
    ("encoding", &["encoding"], false, false),
    (
        "foreign_key_check",
        &["table", "rowid", "parent", "fkid"],
        true,
        true,
    ),
    (
        "foreign_key_list",
        &[
            "id",
            "seq",
            "table",
            "from",
            "to",
            "on_update",
            "on_delete",
            "match",
        ],
        true,
        true,
    ),
    ("foreign_keys", &["foreign_keys"], false, false),
    ("freelist_count", &["freelist_count"], false, false),
    ("full_column_names", &["full_column_names"], false, false),
    ("fullfsync", &["fullfsync"], false, false),
    (
        "function_list",
        &["name", "builtin", "type", "enc", "narg", "flags"],
        false,
        false,
    ),
    ("hard_heap_limit", &["hard_heap_limit"], false, false),
    (
        "ignore_check_constraints",
        &["ignore_check_constraints"],
        false,
        false,
    ),
    ("index_info", &["seqno", "cid", "name"], true, true),
    (
        "index_list",
        &["seq", "name", "unique", "origin", "partial"],
        true,
        true,
    ),
    (
        "index_xinfo",
        &["seqno", "cid", "name", "desc", "coll", "key"],
        true,
        true,
    ),
    ("integrity_check", &["integrity_check"], true, true),
    ("journal_mode", &["journal_mode"], false, true),
    ("journal_size_limit", &["journal_size_limit"], false, true),
    ("legacy_alter_table", &["legacy_alter_table"], false, false),
    ("locking_mode", &["locking_mode"], false, true),
    ("max_page_count", &["max_page_count"], false, true),
    ("module_list", &["name"], false, false),
    ("optimize", &["optimize"], true, false),
    ("page_count", &["page_count"], false, true),
    ("page_size", &["page_size"], false, true),
    ("pragma_list", &["name"], false, false),
    ("query_only", &["query_only"], false, false),
    ("quick_check", &["quick_check"], true, true),
    ("read_uncommitted", &["read_uncommitted"], false, false),
    ("recursive_triggers", &["recursive_triggers"], false, false),
    (
        "reverse_unordered_selects",
        &["reverse_unordered_selects"],
        false,
        false,
    ),
    ("schema_version", &["schema_version"], false, false),
    ("secure_delete", &["secure_delete"], false, false),
    ("short_column_names", &["short_column_names"], false, false),
    ("soft_heap_limit", &["soft_heap_limit"], false, false),
    ("synchronous", &["synchronous"], false, true),
    (
        "table_info",
        &["cid", "name", "type", "notnull", "dflt_value", "pk"],
        true,
        true,
    ),
    (
        "table_list",
        &["schema", "name", "type", "ncol", "wr", "strict"],
        true,
        false,
    ),
    (
        "table_xinfo",
        &[
            "cid",
            "name",
            "type",
            "notnull",
            "dflt_value",
            "pk",
            "hidden",
        ],
        true,
        true,
    ),
    ("temp_store", &["temp_store"], false, false),
    ("threads", &["threads"], false, false),
    ("trusted_schema", &["trusted_schema"], false, false),
    ("user_version", &["user_version"], false, false),
    ("writable_schema", &["writable_schema"], false, false),
];

/// Whether `name` (lower case) is a pragma of the Go build (`pragmaLocate`).
pub fn is_pragma(name: &str) -> bool {
    ALL_PRAGMAS.contains(&name)
}

/// The names `PRAGMA pragma_list` lists.
pub fn pragma_names() -> Vec<&'static str> {
    ALL_PRAGMAS.to_vec()
}

/// `pragma_pragma_list` of the Go build: every pragma name `pragmaLocate` knows.
const ALL_PRAGMAS: &[&str] = &[
    "analysis_limit",
    "application_id",
    "auto_vacuum",
    "automatic_index",
    "busy_timeout",
    "cache_size",
    "cache_spill",
    "case_sensitive_like",
    "cell_size_check",
    "checkpoint_fullfsync",
    "collation_list",
    "compile_options",
    "count_changes",
    "data_version",
    "database_list",
    "defer_foreign_keys",
    "empty_result_callbacks",
    "encoding",
    "foreign_key_check",
    "foreign_key_list",
    "foreign_keys",
    "freelist_count",
    "full_column_names",
    "fullfsync",
    "function_list",
    "hard_heap_limit",
    "ignore_check_constraints",
    "incremental_vacuum",
    "index_info",
    "index_list",
    "index_xinfo",
    "integrity_check",
    "journal_mode",
    "journal_size_limit",
    "legacy_alter_table",
    "locking_mode",
    "max_page_count",
    "mmap_size",
    "module_list",
    "optimize",
    "page_count",
    "page_size",
    "pragma_list",
    "query_only",
    "quick_check",
    "read_uncommitted",
    "recursive_triggers",
    "reverse_unordered_selects",
    "schema_version",
    "secure_delete",
    "short_column_names",
    "shrink_memory",
    "soft_heap_limit",
    "synchronous",
    "table_info",
    "table_list",
    "table_xinfo",
    "temp_store",
    "temp_store_directory",
    "threads",
    "trusted_schema",
    "user_version",
    "wal_autocheckpoint",
    "wal_checkpoint",
    "writable_schema",
];

/// `pragmaVtabConnect`: the declaration of `pragma_<name>`.
fn pragma_declaration(pragma: &str) -> Option<String> {
    let (name, cols, arg, schema) = PRAGMA_TVFS
        .iter()
        .find(|(n, ..)| n.eq_ignore_ascii_case(pragma))?;
    let mut s = String::from("CREATE TABLE x");
    let mut sep = '(';
    for c in cols.iter() {
        s.push(sep);
        s.push_str(&format!("\"{c}\""));
        sep = ',';
    }
    if cols.is_empty() {
        s.push_str(&format!("(\"{name}\""));
    }
    if *arg {
        s.push_str(",arg HIDDEN");
    }
    if *schema {
        s.push_str(",schema HIDDEN");
    }
    s.push(')');
    Some(s)
}

/// `sqlite3LocateTable` for a name that is not in the schema: the eponymous virtual table of
/// that name (`sqlite3VtabEponymousTableInit`), as its columns, or the error its xConnect
/// reports. `None`: no such eponymous table (`no such table`).
///
/// Eponymous are the modules whose `xCreate` is `xConnect` (or 0): `pragma_<name>` for the
/// pragmas above (`sqlite3PragmaVtabRegister`), `json_each` / `json_tree` / `jsonb_each` /
/// `jsonb_tree` (`sqlite3JsonVtabRegister`), `fts3tokenize` and `fts4aux` (connected with no
/// module arguments).
pub fn eponymous(name: &str) -> Option<Result<Vec<Column>, Error>> {
    let lower = name.to_ascii_lowercase();
    let decl = if let Some(p) = lower.strip_prefix("pragma_") {
        pragma_declaration(p)?
    } else {
        match lower.as_str() {
            "json_each" | "json_tree" | "jsonb_each" | "jsonb_tree" => {
                "CREATE TABLE x(key,value,type,atom,id,parent,fullkey,path,json HIDDEN,root HIDDEN)"
                    .to_string()
            }
            "fts3tokenize" => "CREATE TABLE x(input, token, start, end, position)".to_string(),
            "fts4aux" => {
                return Some(Err(Error::Sqlite(
                    "invalid arguments to fts4aux constructor".into(),
                )));
            }
            _ => return None,
        }
    };
    Some(declare(name, &decl))
}

/// Why `sqlite3_declare_vtab` failed.
enum DeclareError {
    /// The declared `CREATE TABLE` was rejected with this message (what
    /// `sqlite3_errmsg(db)` holds afterwards), e.g. `duplicate column name: a`.
    Build(String),
    /// Anything this port does not model.
    Other(Error),
}

/// `sqlite3_declare_vtab` + the HIDDEN processing of `vtabCallConstructor`, for the modules
/// whose declarations are fixed texts (they always declare).
pub(crate) fn declare(module: &str, decl: &str) -> Result<Vec<Column>, Error> {
    declare_vtab(module, decl).map_err(|e| match e {
        DeclareError::Build(m) => {
            Error::Internal(format!("module {module} declared {decl:?}: {m}"))
        }
        DeclareError::Other(e) => e,
    })
}

/// `declare` for a module whose constructor passes the error on: `duplicate column name`
/// (from user-chosen column names, e.g. `fts4(a, a)` or `fts5(t)` in a table `t` whose
/// hidden column is also `t`) is the one rejection this port reproduces; `ctor_failed`
/// says whether the module leaves `*pzErr` unset (fts3/fts4/fts5: `vtable constructor
/// failed: <table>`) or copies `sqlite3_errmsg(db)` (rtree).
fn declare_module(
    module: &str,
    table: &str,
    decl: &str,
    ctor_failed: bool,
) -> Result<Vec<Column>, Error> {
    match declare_vtab(module, decl) {
        Ok(c) => Ok(c),
        Err(DeclareError::Build(m)) => Err(module_error(if ctor_failed {
            format!("vtable constructor failed: {table}")
        } else {
            m
        })),
        Err(DeclareError::Other(e)) => Err(e),
    }
}

fn declare_vtab(module: &str, decl: &str) -> Result<Vec<Column>, DeclareError> {
    let def = match Parser::new(decl).and_then(|mut p| p.parse_schema_stmt()) {
        Ok(Stmt::Table(d)) => d,
        // sqlite3_declare_vtab: the parser's error (what sqlite3_errmsg holds).
        Err(m) => return Err(DeclareError::Build(m)),
        Ok(_) => {
            return Err(DeclareError::Other(Error::Internal(format!(
                "module {module} declared a statement other than CREATE TABLE: {decl}"
            ))));
        }
    };
    let t = build_table(&def, true, 0).map_err(DeclareError::Build)?;
    let mut cols = t.cols;
    for c in cols.iter_mut() {
        let ty = c.decltype().unwrap_or_default();
        let b = ty.as_bytes();
        let n = b.len();
        let mut found = None;
        for i in 0..n {
            let word = b.get(i..i + 6);
            if word.is_some_and(|w| w.eq_ignore_ascii_case(b"hidden"))
                && (i == 0 || b.get(i - 1) == Some(&b' '))
                && (i + 6 == n || b.get(i + 6) == Some(&b' '))
            {
                found = Some(i);
                break;
            }
        }
        if let Some(i) = found {
            let ndel = 6 + usize::from(i + 6 < n);
            let mut nb: Vec<u8> = b.to_vec();
            nb.drain(i..(i + ndel).min(n));
            if nb.len() == i && i > 0 {
                nb.truncate(i - 1);
            }
            c.hidden = true;
            c.typ = Some(String::from_utf8_lossy(&nb).into_owned());
        }
    }
    Ok(cols)
}

// ---------------------------------------------------------------------- fts3 / fts4

/// `sqlite3Fts3IsIdChar`.
fn fts3_is_id_char(c: u8) -> bool {
    c & 0x80 != 0 || c.is_ascii_alphanumeric() || c == b'$' || c == b'_'
}

/// `sqlite3Fts3NextToken`: (start, length) of the next token of `z` from `from`.
fn fts3_next_token(z: &[u8], from: usize) -> Option<(usize, usize)> {
    let at = |k: usize| z.get(k).copied().unwrap_or(0);
    let mut z1 = from;
    loop {
        let c = at(z1);
        match c {
            0 => return None,
            b'\'' | b'"' | b'`' => {
                let mut z2 = z1;
                loop {
                    z2 += 1;
                    let x = at(z2);
                    if x == 0 {
                        break;
                    }
                    if x == c {
                        z2 += 1;
                        if at(z2) != c {
                            break;
                        }
                    }
                }
                return Some((z1, z2 - z1));
            }
            b'[' => {
                let mut z2 = z1 + 1;
                while at(z2) != 0 && at(z2) != b']' {
                    z2 += 1;
                }
                if at(z2) != 0 {
                    z2 += 1;
                }
                return Some((z1, z2 - z1));
            }
            _ => {
                if fts3_is_id_char(c) {
                    let mut z2 = z1 + 1;
                    while fts3_is_id_char(at(z2)) {
                        z2 += 1;
                    }
                    return Some((z1, z2 - z1));
                }
                z1 += 1;
            }
        }
    }
}

/// `sqlite3Fts3Dequote`.
fn fts3_dequote(s: &[u8]) -> Vec<u8> {
    let Some(&q0) = s.first() else {
        return Vec::new();
    };
    if !matches!(q0, b'[' | b'\'' | b'"' | b'`') {
        return s.to_vec();
    }
    let quote = if q0 == b'[' { b']' } else { q0 };
    let mut out = Vec::new();
    let mut i = 1;
    while let Some(&c) = s.get(i) {
        if c == quote {
            if s.get(i + 1) != Some(&quote) {
                break;
            }
            out.push(quote);
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Bytes of a module argument as text: bytes that are not UTF-8 are carried as Go's bytes
/// (ADR-018 escapes), as SQLite hands them on.
fn utf8(b: Vec<u8>, module: &str) -> Result<String, Error> {
    let _ = module;
    Ok(match String::from_utf8(b) {
        Ok(s) => s,
        Err(e) => crate::text::from_go_bytes(e.as_bytes()).into_owned(),
    })
}

/// `fts3tokConnectMethod`: the first argument names the tokenizer (`unknown tokenizer: x`),
/// the others go to its xCreate (a failure leaves no message).
fn fts3tokenize(table: &str, args: &[String]) -> Result<(), Error> {
    let Some(first) = args.first() else {
        return Ok(());
    };
    let deq = |a: &String| fts3_dequote(a.trim().as_bytes());
    let name = utf8(deq(first), "fts3tokenize")?;
    let rest: Vec<Vec<u8>> = args.iter().skip(1).map(deq).collect();
    match name.as_str() {
        "simple" | "porter" => Ok(()),
        "unicode61" => {
            if rest.iter().all(|a| {
                matches!(
                    a.as_slice(),
                    b"remove_diacritics=0" | b"remove_diacritics=1" | b"remove_diacritics=2"
                ) || a.starts_with(b"tokenchars=")
                    || a.starts_with(b"separators=")
            }) {
                Ok(())
            } else {
                Err(ctor_failed(table))
            }
        }
        _ => Err(module_error(format!("unknown tokenizer: {name}"))),
    }
}

/// `sqlite3Fts3InitTokenizer` for the tokenizers of the Go build (simple, porter, unicode61).
fn fts3_tokenizer(spec: &str, module: &str) -> Result<(), Error> {
    let z = spec.as_bytes();
    let (name, mut next) = match fts3_next_token(z, 0) {
        Some((s, n)) => (fts3_dequote(z.get(s..s + n).unwrap_or_default()), s + n + 1),
        None => (Vec::new(), z.len() + 1),
    };
    let name = utf8(name, module)?;
    let mut args = Vec::new();
    while next < z.len() {
        let Some((s, n)) = fts3_next_token(z, next) else {
            break;
        };
        args.push(fts3_dequote(z.get(s..s + n).unwrap_or_default()));
        next = s + n + 1;
    }
    match name.as_str() {
        "simple" => {
            if args.get(1).is_some_and(|d| d.iter().any(|&c| c >= 0x80)) {
                return Err(module_error("unknown tokenizer"));
            }
            Ok(())
        }
        "porter" => Ok(()),
        "unicode61" => {
            // unicodeCreate: tokenchars= and separators= take any characters.
            for a in &args {
                if !matches!(
                    a.as_slice(),
                    b"remove_diacritics=0" | b"remove_diacritics=1" | b"remove_diacritics=2"
                ) && !a.starts_with(b"tokenchars=")
                    && !a.starts_with(b"separators=")
                {
                    return Err(module_error("unknown tokenizer"));
                }
            }
            Ok(())
        }
        _ => Err(module_error(format!("unknown tokenizer: {name}"))),
    }
}

/// `fts3PrefixParameter`.
fn fts3_prefix_ok(param: &str) -> bool {
    let b = param.as_bytes();
    let mut n_index = 1;
    if !b.is_empty() {
        n_index += 1 + b.iter().filter(|&&c| c == b',').count();
    }
    let mut p = 0usize;
    let mut i = 1;
    while i < n_index {
        let start = p;
        while b.get(p).is_some_and(u8::is_ascii_digit) {
            p += 1;
        }
        if p == start {
            return false;
        }
        let digits = std::str::from_utf8(b.get(start..p).unwrap_or_default()).unwrap_or("");
        let v: u64 = digits.parse().unwrap_or(u64::MAX);
        let v = if v > 10_000_000 { 0 } else { v };
        if v == 0 {
            n_index -= 1;
        } else {
            i += 1;
        }
        p += 1;
    }
    true
}

fn fts3(
    schema: &Schema,
    table: &str,
    module: &str,
    args: &[String],
    reader: &dyn RowReader,
) -> Result<String, Error> {
    let is_fts4 = module.as_bytes().get(3) == Some(&b'4');
    let mut tokenizer_seen = false;
    let mut cols: Vec<&str> = Vec::new();
    let (mut prefix, mut compress, mut uncompress, mut content, mut languageid) = (
        None::<String>,
        None::<String>,
        None::<String>,
        None::<String>,
        None::<String>,
    );
    let mut notindexed: Vec<String> = Vec::new();
    for z in args {
        let zb = z.as_bytes();
        if !tokenizer_seen
            && zb.len() > 8
            && zb
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"tokenize"))
            && !zb.get(8).copied().is_some_and(fts3_is_id_char)
        {
            tokenizer_seen = true;
            fts3_tokenizer(z.get(9..).unwrap_or_default(), module)?;
        } else if is_fts4 && z.contains('=') {
            let eq = z.find('=').unwrap_or(0);
            let key = z.get(..eq).unwrap_or_default();
            let val = utf8(
                fts3_dequote(z.get(eq + 1..).unwrap_or_default().as_bytes()),
                module,
            )?;
            match key.to_ascii_lowercase().as_str() {
                "matchinfo" => {
                    if !val.eq_ignore_ascii_case("fts3") {
                        return Err(module_error(format!("unrecognized matchinfo: {val}")));
                    }
                }
                "prefix" => prefix = Some(val),
                "compress" => compress = Some(val),
                "uncompress" => uncompress = Some(val),
                "order" => {
                    if !val.eq_ignore_ascii_case("asc") && !val.eq_ignore_ascii_case("desc") {
                        return Err(module_error(format!("unrecognized order: {val}")));
                    }
                }
                "content" => content = Some(val),
                "languageid" => languageid = Some(val),
                "notindexed" => notindexed.push(val),
                _ => return Err(module_error(format!("unrecognized parameter: {z}"))),
            }
        } else {
            cols.push(z);
        }
    }
    let mut content_cols: Vec<String> = Vec::new();
    if let Some(ct) = &content {
        compress = None;
        uncompress = None;
        if cols.is_empty() {
            // fts3ContentColumns: the column names of `SELECT * FROM 'main'.'<content>'`.
            let Some(t) = schema.find_table(ct) else {
                return Err(module_error(format!("no such table: main.{ct}")));
            };
            if matches!(t.kind, TabKind::Ordinary) {
                content_cols.extend(t.cols.iter().map(|c| c.name.clone()));
            } else {
                // A view or virtual table: the names its `SELECT *` gives, or the error
                // preparing it reports.
                content_cols.extend(reader.select_star(t)?);
            }
            if let Some(lid) = &languageid
                && let Some(j) = content_cols.iter().position(|c| stricmp(c, lid))
            {
                content_cols.remove(j);
            }
            cols = content_cols.iter().map(String::as_str).collect();
        }
    }
    let mut names: Vec<String> = Vec::new();
    for c in &cols {
        let b = c.as_bytes();
        let tok = fts3_next_token(b, 0).map(|(s, n)| b.get(s..s + n).unwrap_or_default().to_vec());
        names.push(utf8(fts3_dequote(&tok.unwrap_or_default()), module)?);
    }
    if names.is_empty() {
        names.push("content".into());
    }
    if let Some(p) = &prefix
        && !fts3_prefix_ok(p)
    {
        return Err(module_error(format!("error parsing prefix parameter: {p}")));
    }
    // sqlite3Fts3ErrMsg replaces the message each time: the last unmatched one is reported.
    if let Some(n) = notindexed
        .iter()
        .rev()
        .find(|n| !names.iter().any(|c| c.len() == n.len() && stricmp(c, n)))
    {
        return Err(module_error(format!("no such column: {n}")));
    }
    if compress.is_some() != uncompress.is_some() {
        let miss = if compress.is_none() {
            "compress"
        } else {
            "uncompress"
        };
        return Err(module_error(format!(
            "missing {miss} parameter in fts4 constructor"
        )));
    }
    let mut z_cols = String::new();
    for n in &names {
        z_cols.push_str(&q(n));
        z_cols.push_str(", ");
    }
    Ok(format!(
        "CREATE TABLE x({z_cols} {} HIDDEN, docid HIDDEN, {} HIDDEN)",
        q(table),
        q(languageid.as_deref().unwrap_or("__langid"))
    ))
}

fn fts4aux(args: &[String]) -> Result<String, Error> {
    // argc is 3 + the number of arguments; two arguments need argv[1] == "temp".
    if args.len() != 1 {
        return Err(module_error("invalid arguments to fts4aux constructor"));
    }
    Ok("CREATE TABLE x(term, col, documents, occurrences, languageid HIDDEN)".to_string())
}

// ---------------------------------------------------------------------- fts5

fn fts5_is_bareword(c: u8) -> bool {
    c & 0x80 != 0 || c == 0x1a || c.is_ascii_alphanumeric() || c == b'_'
}

/// `fts5Dequote`: (dequoted, bytes consumed).
pub(crate) fn fts5_dequote(z: &[u8]) -> (Vec<u8>, usize) {
    let q0 = z.first().copied().unwrap_or(0);
    let q = if q0 == b'[' { b']' } else { q0 };
    let mut out = Vec::new();
    let mut i = 1;
    while let Some(&c) = z.get(i) {
        if c == q {
            if z.get(i + 1) != Some(&q) {
                i += 1;
                break;
            }
            i += 2;
            out.push(q);
        } else {
            out.push(c);
            i += 1;
        }
    }
    (out, i)
}

/// `fts5ConfigGobbleWord`: (word, rest offset, quoted) or None.
fn fts5_gobble(z: &[u8], from: usize) -> Option<(Vec<u8>, usize, bool)> {
    let rest = z.get(from..).unwrap_or_default();
    if matches!(rest.first(), Some(b'"' | b'\'' | b'[' | b'`')) {
        let (w, n) = fts5_dequote(rest);
        return Some((w, from + n, true));
    }
    let n = rest.iter().take_while(|&&c| fts5_is_bareword(c)).count();
    if n == 0 {
        return None;
    }
    Some((rest.get(..n).unwrap_or_default().to_vec(), from + n, false))
}

fn skip_ws(z: &[u8], mut p: usize) -> usize {
    while z.get(p) == Some(&b' ') {
        p += 1;
    }
    p
}

fn fts5(
    schema: &Schema,
    table: &str,
    args: &[String],
    reader: &dyn RowReader,
) -> Result<String, Error> {
    const M: &str = "fts5";
    if stricmp(table, "rank") {
        return Err(module_error(format!("reserved fts5 table name: {table}")));
    }
    let mut cols: Vec<String> = Vec::new();
    let mut content_none = false;
    let mut content_seen = false;
    let mut tokenize_seen = false;
    let mut trigram_args: Option<Vec<String>> = None;
    let (mut contentless_delete, mut contentless_unindexed, mut columnsize) = (false, false, true);
    let mut content_rowid_seen = false;
    for orig in args {
        let z = orig.as_bytes();
        let parse_err = || module_error(format!("parse error in \"{orig}\""));
        let Some((one, mut p, quoted)) = fts5_gobble(z, 0) else {
            return Err(parse_err());
        };
        p = skip_ws(z, p);
        let mut option = false;
        if z.get(p) == Some(&b'=') {
            option = true;
            if quoted {
                return Err(parse_err());
            }
            p += 1;
        }
        p = skip_ws(z, p);
        let mut two: Option<Vec<u8>> = None;
        if p < z.len() {
            let Some((w, np, _)) = fts5_gobble(z, p) else {
                return Err(parse_err());
            };
            if np < z.len() {
                return Err(parse_err());
            }
            two = Some(w);
        }
        let one = utf8(one, M)?;
        if option {
            let arg = utf8(two.unwrap_or_default(), M)?;
            let n = one.len();
            let is = |w: &str| {
                w.len() >= n
                    && w.as_bytes()
                        .get(..n)
                        .is_some_and(|x| x.eq_ignore_ascii_case(one.as_bytes()))
            };
            let bool_arg = |what: &str| -> Result<bool, Error> {
                match arg.as_str() {
                    "0" => Ok(false),
                    "1" => Ok(true),
                    _ => Err(module_error(format!("malformed {what}=... directive"))),
                }
            };
            if is("prefix") {
                let b = arg.as_bytes();
                let mut q = 0;
                let mut first = true;
                let mut count = 0;
                loop {
                    while b.get(q) == Some(&b' ') {
                        q += 1;
                    }
                    if !first && b.get(q) == Some(&b',') {
                        q += 1;
                        while b.get(q) == Some(&b' ') {
                            q += 1;
                        }
                    } else if q >= b.len() {
                        break;
                    }
                    if !b.get(q).is_some_and(u8::is_ascii_digit) {
                        return Err(module_error("malformed prefix=... directive"));
                    }
                    if count == 31 {
                        return Err(module_error("too many prefix indexes (max 31)"));
                    }
                    let mut v = 0u32;
                    while let Some(d) = b.get(q).filter(|c| c.is_ascii_digit()) {
                        if v >= 1000 {
                            break;
                        }
                        v = v * 10 + u32::from(d - b'0');
                        q += 1;
                    }
                    if v == 0 || v >= 1000 {
                        return Err(module_error("prefix length out of range (max 999)"));
                    }
                    count += 1;
                    first = false;
                }
            } else if is("tokenize") {
                if tokenize_seen {
                    return Err(module_error("multiple tokenize=... directives"));
                }
                tokenize_seen = true;
                let words = fts5_tokenize_words(&arg)
                    .ok_or_else(|| module_error("parse error in tokenize directive"))?;
                if words.first().is_some_and(|w| stricmp(w, "trigram")) {
                    trigram_args = Some(words.get(1..).unwrap_or_default().to_vec());
                }
            } else if is("content") {
                if content_seen {
                    return Err(module_error("multiple content=... directives"));
                }
                content_seen = true;
                content_none = arg.is_empty();
            } else if is("contentless_delete") {
                contentless_delete = bool_arg("contentless_delete")?;
            } else if is("contentless_unindexed") {
                contentless_unindexed = bool_arg("contentless_delete")?;
            } else if is("content_rowid") {
                if content_rowid_seen {
                    return Err(module_error("multiple content_rowid=... directives"));
                }
                content_rowid_seen = true;
            } else if is("columnsize") {
                columnsize = bool_arg("columnsize")?;
            } else if is("locale") {
                bool_arg("locale")?;
            } else if is("detail") {
                // fts5ConfigSetEnum: the value names exactly one of the words by a
                // case-insensitive prefix (`detail=col` is `columns`; `detail=` is ambiguous).
                let matches = ["none", "full", "columns"]
                    .iter()
                    .filter(|w| {
                        arg.len() <= w.len()
                            && w.as_bytes()
                                .get(..arg.len())
                                .is_some_and(|x| x.eq_ignore_ascii_case(arg.as_bytes()))
                    })
                    .count();
                if matches != 1 {
                    return Err(module_error("malformed detail=... directive"));
                }
            } else if is("tokendata") {
                bool_arg("tokendata")?;
            } else {
                return Err(module_error(format!("unrecognized option: \"{one}\"")));
            }
        } else {
            if stricmp(&one, "rank") || stricmp(&one, "rowid") {
                return Err(module_error(format!("reserved fts5 column name: {one}")));
            }
            if let Some(t) = two {
                let t = utf8(t, M)?;
                if !stricmp(&t, "unindexed") {
                    return Err(module_error(format!("unrecognized column option: {t}")));
                }
            }
            cols.push(one);
        }
    }
    if contentless_delete && !content_none {
        return Err(module_error(
            "contentless_delete=1 requires a contentless table",
        ));
    }
    if contentless_delete && !columnsize {
        return Err(module_error(
            "contentless_delete=1 is incompatible with columnsize=0",
        ));
    }
    if contentless_unindexed && !content_none {
        return Err(module_error(
            "contentless_unindexed=1 requires a contentless table",
        ));
    }
    if cols.is_empty() {
        // sqlite3Fts5ConfigParse fails without setting the message.
        return Err(ctor_failed(table));
    }
    // sqlite3Fts5TokenizerPreload: a trigram tokenizer is created by xConnect (fts5TriCreate).
    if let Some(args) = &trigram_args
        && !trigram_args_ok(args)
    {
        return Err(module_error("error in tokenizer constructor"));
    }
    // sqlite3Fts5ConfigLoad: `SELECT k, v FROM 'main'.'<table>_config'`; a statement that
    // does not prepare fails the constructor without a message; the last `version` row's
    // `sqlite3_value_int` must be 4 or 5.
    let cfg_name = format!("{table}_config");
    let Some(cfg) = schema.find_table(&cfg_name) else {
        return Err(ctor_failed(table));
    };
    let cfg_rows: QueryRows = match &cfg.kind {
        TabKind::Ordinary => {
            let (Some(k), Some(v)) = (col_or_rowid(cfg, "k"), col_or_rowid(cfg, "v")) else {
                return Err(ctor_failed(table));
            };
            let rows = reader
                .rows(cfg)?
                .into_iter()
                .map(|(rowid, row)| {
                    let get = |c: Option<usize>| match c {
                        Some(i) => row.get(i).cloned().unwrap_or(Value::Null),
                        None => Value::Integer(rowid),
                    };
                    vec![get(k), get(v)]
                })
                .collect();
            QueryRows {
                rows,
                ordered: true,
                alts: Vec::new(),
            }
        }
        // A view or a virtual table: SQLite runs the statement (ADR-029 point 2).
        _ => match reader.query(cfg, &["k", "v"])? {
            Some(r) => r,
            None => return Err(ctor_failed(table)),
        },
    };
    // The last row whose key is `version` (sqlite3_stricmp of sqlite3_column_text) wins.
    let is_version = |row: &Vec<Value>| -> bool {
        let key = match row.first() {
            Some(Value::Text(t)) => Some(crate::text::to_go_bytes(t).into_owned()),
            Some(Value::Blob(b)) => Some(b.clone()),
            Some(Value::Integer(i)) => Some(i.to_string().into_bytes()),
            Some(Value::Real(r)) => Some(crate::text::real_text(*r).into_bytes()),
            _ => None,
        };
        key.is_some_and(|k| {
            let end = k.iter().position(|&c| c == 0).unwrap_or(k.len());
            k.get(..end)
                .is_some_and(|k| k.eq_ignore_ascii_case(b"version"))
        })
    };
    let last_version = |order: &mut dyn Iterator<Item = usize>| -> i64 {
        let mut version: i64 = 0;
        for i in order {
            if let Some(row) = cfg_rows.rows.get(i)
                && is_version(row)
            {
                version = value_int(row.get(1).unwrap_or(&Value::Null));
            }
        }
        version
    };
    let version = last_version(&mut (0..cfg_rows.rows.len()));
    if !cfg_rows.ordered {
        // Every order the planner may choose must give the same answer: each known order, or
        // (with no known set of orders) any order, i.e. all `version` rows agree.
        let same = if cfg_rows.alts.is_empty() {
            cfg_rows
                .rows
                .iter()
                .filter(|r| is_version(r))
                .all(|r| value_int(r.get(1).unwrap_or(&Value::Null)) == version)
        } else {
            cfg_rows
                .alts
                .iter()
                .all(|a| last_version(&mut a.iter().copied()) == version)
        };
        if !same {
            return Err(unsupported(
                M,
                format!(
                    "{cfg_name} yields `version` rows with different values in an order SQLite's query planner chooses"
                ),
            ));
        }
    }
    if version != 4 && version != 5 {
        return Err(module_error(format!(
            "invalid fts5 file format (found {version}, expected 4 or 5) - run 'rebuild'"
        )));
    }
    let mut sql = String::from("CREATE TABLE x(");
    for (i, c) in cols.iter().enumerate() {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str(&q(c));
    }
    sql.push_str(&format!(", {} HIDDEN, rank HIDDEN)", q(table)));
    Ok(sql)
}

/// `fts5TriCreate`: pairs of `case_sensitive 0|1` and `remove_diacritics 0|1|2`, and
/// diacritics are only removed from case-folded text.
fn trigram_args_ok(args: &[String]) -> bool {
    if args.len() % 2 == 1 {
        return false;
    }
    let (mut fold, mut fold_param) = (true, false);
    for pair in args.chunks(2) {
        let (Some(k), Some(v)) = (pair.first(), pair.get(1)) else {
            return false;
        };
        if stricmp(k, "case_sensitive") {
            match v.as_str() {
                "0" => fold = true,
                "1" => fold = false,
                _ => return false,
            }
        } else if stricmp(k, "remove_diacritics") {
            match v.as_str() {
                "0" => fold_param = false,
                "1" | "2" => fold_param = true,
                _ => return false,
            }
        } else {
            return false;
        }
    }
    !(fold_param && !fold)
}

/// The words of a `tokenize=` value (`fts5ConfigParseSpecial`), or None on a parse error.
fn fts5_tokenize_words(arg: &str) -> Option<Vec<String>> {
    let b = arg.as_bytes();
    let mut p = 0;
    let mut words = Vec::new();
    while p < b.len() {
        p = skip_ws(b, p);
        let start = p;
        if b.get(p) == Some(&b'\'') {
            // fts5ConfigSkipLiteral for a string: '...' with '' escapes
            p += 1;
            loop {
                match b.get(p) {
                    None => return None,
                    Some(b'\'') => {
                        p += 1;
                        if b.get(p) != Some(&b'\'') {
                            break;
                        }
                        p += 1;
                    }
                    Some(_) => p += 1,
                }
            }
            let (w, _) = fts5_dequote(b.get(start..p).unwrap_or_default());
            words.push(String::from_utf8(w).ok()?);
        } else {
            let n = b
                .get(p..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&c| fts5_is_bareword(c))
                .count();
            if n == 0 {
                return None;
            }
            p += n;
            words.push(String::from_utf8(b.get(start..p)?.to_vec()).ok()?);
        }
        p = skip_ws(b, p);
    }
    Some(words)
}

/// The `detail=` mode of an fts5 table that connected (`fts5ConfigParseSpecial` /
/// `fts5ConfigSetEnum`): 0 full, 1 none, 2 columns; the last `detail=` option wins. Options
/// are matched by a prefix of their name in the order `sqlite3Fts5ConfigParse` tries them.
pub(crate) fn fts5_detail(args: &[String]) -> u8 {
    let mut detail = 0;
    for orig in args {
        let z = orig.as_bytes();
        let Some((one, p, quoted)) = fts5_gobble(z, 0) else {
            continue;
        };
        let p = skip_ws(z, p);
        if quoted || z.get(p) != Some(&b'=') {
            continue;
        }
        let p = skip_ws(z, p + 1);
        let two = match fts5_gobble(z, p) {
            Some((w, _, _)) if p < z.len() => w,
            _ => Vec::new(),
        };
        let n = one.len();
        let is = |w: &str| {
            w.len() >= n
                && w.as_bytes()
                    .get(..n)
                    .is_some_and(|x| x.eq_ignore_ascii_case(&one))
        };
        let earlier = [
            "prefix",
            "tokenize",
            "content",
            "contentless_delete",
            "contentless_unindexed",
            "content_rowid",
            "columnsize",
            "locale",
        ];
        if earlier.iter().any(|w| is(w)) || !is("detail") {
            continue;
        }
        let found: Vec<u8> = [(b"full".as_slice(), 0u8), (b"none", 1), (b"columns", 2)]
            .iter()
            .filter(|(w, _)| {
                two.len() <= w.len()
                    && w.get(..two.len())
                        .is_some_and(|x| x.eq_ignore_ascii_case(&two))
            })
            .map(|(_, d)| *d)
            .collect();
        if let [d] = found.as_slice() {
            detail = *d;
        }
    }
    detail
}

fn fts5vocab(args: &[String]) -> Result<String, Error> {
    if args.len() != 2 {
        return Err(module_error("wrong number of vtable arguments"));
    }
    let raw = args.get(1).map(String::as_str).unwrap_or("");
    let ty = match raw.as_bytes().first() {
        Some(b'"' | b'\'' | b'[' | b'`') => utf8(fts5_dequote(raw.as_bytes()).0, "fts5vocab")?,
        _ => raw.to_string(),
    };
    if stricmp(&ty, "col") {
        Ok("CREATE TABlE vocab(term, col, doc, cnt)".into())
    } else if stricmp(&ty, "row") {
        Ok("CREATE TABlE vocab(term, doc, cnt)".into())
    } else if stricmp(&ty, "instance") {
        Ok("CREATE TABlE vocab(term, doc, col, offset)".into())
    } else {
        Err(module_error(format!(
            "fts5vocab: unknown table type: {}",
            q(&ty)
        )))
    }
}

// ---------------------------------------------------------------------- rtree

/// `rtreeTokenLength`: the length of the first SQLite token of `z`.
fn token_len(z: &str) -> usize {
    get_token(z.as_bytes()).1
}

fn rtree(
    schema: &Schema,
    table: &str,
    args: &[String],
    int32: bool,
    reader: &dyn RowReader,
) -> Result<String, Error> {
    const M: &str = "rtree";
    let argc = args.len() + 3;
    if !(6..=100 + 3).contains(&argc) {
        return Err(module_error(if argc >= 6 {
            "Too many columns for an rtree table"
        } else {
            "Too few columns for an rtree table"
        }));
    }
    let first = args.first().map(String::as_str).unwrap_or("");
    let mut sql = format!(
        "CREATE TABLE x({} INT",
        first.get(..token_len(first)).unwrap_or(first)
    );
    let (mut n_aux, mut n_dim2) = (0usize, 0usize);
    let mut stopped = false;
    for a in args.iter().skip(1) {
        if let Some(rest) = a.strip_prefix('+') {
            n_aux += 1;
            sql.push(',');
            sql.push_str(rest.get(..token_len(rest)).unwrap_or(rest));
        } else if n_aux > 0 {
            stopped = true;
            break;
        } else {
            n_dim2 += 1;
            sql.push(',');
            sql.push_str(a.get(..token_len(a)).unwrap_or(a));
            sql.push_str(if int32 { " INT" } else { " REAL" });
        }
    }
    sql.push_str(");");
    if stopped {
        return Err(module_error("Auxiliary rtree columns must be last"));
    }
    declare_module(M, table, &sql, false)?;
    let n_dim = n_dim2 / 2;
    if n_dim < 1 {
        return Err(module_error("Too few columns for an rtree table"));
    } else if n_dim2 > 10 {
        return Err(module_error("Too many columns for an rtree table"));
    } else if n_dim2 % 2 != 0 {
        return Err(module_error("Wrong number of columns for an rtree table"));
    }
    // getNodeSize: `SELECT length(data) FROM 'main'.'<t>_node' WHERE nodeno = 1`, then the
    // statements of rtreeSqlInit; an error is sqlite3_errmsg's.
    let shadow = |suffix: &str| -> Result<&Table, Error> {
        let n = format!("{table}{suffix}");
        let t = schema
            .find_table(&n)
            .ok_or_else(|| module_error(format!("no such table: main.{n}")))?;
        match t.kind {
            TabKind::Ordinary => Ok(t),
            // The INSERT of rtreeSqlInit cannot target a view (getNodeSize's query on a view
            // node table would otherwise run it: either it reports an undersize node or the
            // INSERT fails; this reader reports the INSERT's error).
            TabKind::View { .. } | TabKind::Ephemeral => Err(module_error(format!(
                "cannot modify {} because it is a view",
                t.name
            ))),
            TabKind::Virtual { .. } => Err(module_error(format!(
                "cannot use virtual table {} as an rtree shadow table",
                t.name
            ))),
        }
    };
    let need = |t: &Table, col: &str| -> Result<Option<usize>, Error> {
        col_or_rowid(t, col).ok_or_else(|| module_error(format!("no such column: {col}")))
    };
    // `INSERT ... VALUES(?1, ?2)`: the table must have two insertable columns.
    let two_values = |t: &Table| -> Result<(), Error> {
        let n = t.cols.iter().filter(|c| c.generated == 0).count();
        if n != 2 {
            return Err(module_error(format!(
                "table main.{} has {n} columns but 2 values were supplied",
                t.name
            )));
        }
        Ok(())
    };
    let node = shadow("_node")?;
    let data = need(node, "data")?;
    let nodeno = need(node, "nodeno")?;
    let mut size: i64 = 0;
    for (rowid, row) in reader.rows(node)? {
        let get = |c: Option<usize>| match c {
            Some(i) => row.get(i).cloned().unwrap_or(Value::Null),
            None => Value::Integer(rowid),
        };
        let is_one = match get(nodeno) {
            Value::Integer(1) => true,
            Value::Real(f) => f == 1.0,
            _ => false,
        };
        if is_one {
            // length(data) as sqlite3_column_int reads it.
            size = match get(data) {
                Value::Blob(b) => i64::try_from(b.len()).unwrap_or(i64::MAX),
                Value::Text(t) => i64::try_from(
                    crate::text::to_go_bytes(&t)
                        .split(|&c| c == 0)
                        .next()
                        .map_or(0, |b| String::from_utf8_lossy(b).chars().count()),
                )
                .unwrap_or(0),
                Value::Integer(i) => i64::try_from(i.to_string().len()).unwrap_or(0),
                Value::Real(_) | Value::Null => 0,
            };
            break;
        }
    }
    if size < 448 {
        return Err(Error::Sqlite(format!(
            "undersize RTree blobs in \"{table}_node\""
        )));
    }
    // rtreeSqlInit's statements, in order.
    two_values(node)?;
    let rowid_t = shadow("_rowid")?;
    need(rowid_t, "nodeno")?;
    need(rowid_t, "rowid")?;
    if n_aux == 0 {
        two_values(rowid_t)?;
    } else {
        // `INSERT INTO ...(rowid,nodeno)VALUES(?1,?2)ON CONFLICT(rowid)DO UPDATE ...`: the
        // conflict target must be the rowid (INTEGER PRIMARY KEY or the real rowid).
        if let Some(i) = rowid_t.col_index("rowid")
            && i32::try_from(i).ok() != Some(rowid_t.ipkey)
        {
            return Err(module_error(
                "ON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint",
            ));
        }
    }
    let parent = shadow("_parent")?;
    need(parent, "parentnode")?;
    need(parent, "nodeno")?;
    two_values(parent)?;
    // The auxiliary columns' `UPDATE ... SET a0=?2, ...` statement.
    for i in 0..n_aux {
        need(rowid_t, &format!("a{i}"))?;
    }
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader for constructors that read nothing.
    struct NoRows;
    impl RowReader for NoRows {
        fn rows(&self, _: &Table) -> Result<Vec<(i64, Vec<Value>)>, Error> {
            Ok(Vec::new())
        }
        fn select_star(&self, _: &Table) -> Result<Vec<String>, Error> {
            Ok(Vec::new())
        }
        fn query(&self, _: &Table, _: &[&str]) -> Result<Option<QueryRows>, Error> {
            Ok(None)
        }
    }

    #[test]
    fn fts3_declarations() {
        let schema = Schema::default();
        let d = fts3(
            &schema,
            "f3",
            "fts3",
            &["a TEXT".into(), "\"b c\"".into(), "tokenize=simple".into()],
            &NoRows,
        );
        assert_eq!(
            d.ok().as_deref(),
            Some("CREATE TABLE x('a', 'b c',  'f3' HIDDEN, docid HIDDEN, '__langid' HIDDEN)")
        );
        let d = fts3(
            &schema,
            "f4",
            "fts4",
            &[
                "x".into(),
                "y".into(),
                "languageid=\"lid\"".into(),
                "notindexed=y".into(),
            ],
            &NoRows,
        );
        assert!(d.is_ok_and(|s| s.ends_with("'lid' HIDDEN)")));
        assert!(
            matches!(fts3(&schema, "f", "fts4", &["foo=1".into()], &NoRows), Err(Error::Sqlite(m)) if m == "unrecognized parameter: foo=1")
        );
        assert!(fts3_prefix_ok("2,3") && !fts3_prefix_ok("x"));
        assert!(
            matches!(fts3(&schema, "f", "fts4", &["content=nope".into()], &NoRows), Err(Error::Sqlite(m)) if m == "no such table: main.nope")
        );
        assert!(
            matches!(fts3(&schema, "f", "fts4", &["tokenize=unicode61 \"x=1\"".into()], &NoRows), Err(Error::Sqlite(m)) if m == "unknown tokenizer")
        );
        assert!(
            fts3(
                &schema,
                "f",
                "fts4",
                &[
                    "a".into(),
                    "tokenize=unicode61 \"tokenchars=.\" \"separators=x\"".into()
                ],
                &NoRows
            )
            .is_ok()
        );
        // sqlite3Fts3ErrMsg keeps the last message: the last unmatched notindexed= column.
        assert!(
            matches!(fts3(&schema, "f", "fts4", &["a".into(), "notindexed=x".into(), "notindexed=y".into()], &NoRows), Err(Error::Sqlite(m)) if m == "no such column: y")
        );
    }

    #[test]
    fn duplicate_declared_columns() {
        // fts3/fts4/fts5 leave *pzErr unset when sqlite3_declare_vtab fails; rtree copies
        // sqlite3_errmsg(db).
        assert!(
            matches!(declare_module("fts4", "t", "CREATE TABLE x('docid', 't' HIDDEN, docid HIDDEN, '__langid' HIDDEN)", true), Err(Error::Sqlite(m)) if m == "vtable constructor failed: t")
        );
        assert!(
            matches!(declare_module("rtree", "t", "CREATE TABLE x(id INT,a REAL,A REAL);", false), Err(Error::Sqlite(m)) if m == "duplicate column name: A")
        );
    }

    #[test]
    fn trigram_arguments() {
        let ok = |a: &[&str]| trigram_args_ok(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(ok(&[]));
        assert!(ok(&["case_sensitive", "1"]));
        assert!(ok(&["CASE_SENSITIVE", "0", "remove_diacritics", "2"]));
        assert!(!ok(&["case_sensitive"]));
        assert!(!ok(&["case_sensitive", "1", "remove_diacritics", "1"]));
        assert!(!ok(&["case_sensitive", "01"]));
        assert!(!ok(&["foo", "1"]));
    }

    #[test]
    fn declare_hidden() {
        let cols = declare("t", "CREATE TABLE x('a', 'f' HIDDEN, rank HIDDEN)").unwrap_or_default();
        let v: Vec<(String, bool, String)> = cols
            .iter()
            .map(|c| (c.name.clone(), c.hidden, c.decltype().unwrap_or_default()))
            .collect();
        assert_eq!(
            v,
            [
                ("a".into(), false, String::new()),
                ("f".into(), true, String::new()),
                ("rank".into(), true, String::new())
            ]
        );
    }
}
