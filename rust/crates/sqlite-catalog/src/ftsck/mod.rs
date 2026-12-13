//! The `xIntegrity` methods of fts3/fts4 and fts5 tables (`pragma_integrity_check`):
//! `sqlite3Fts3IntegrityCheck` (the checksum of the index against the checksum of the
//! tokenized content) and `sqlite3Fts5StorageIntegrity` + `sqlite3Fts5IndexIntegrityCheck`
//! (the same checksums, the `%_docsize` sizes, the totals record, the row counts, and each
//! segment's pages against `%_idx`). A damaged index is reported with SQLite's text,
//! `malformed inverted index for FTS<n> table main.<t>`.
//!
//! Tokenizers: fts3/fts4 `simple`, `porter` and `unicode61`, fts5 `unicode61`, `ascii`,
//! `trigram` and `porter` (`tok.rs`, `porter.rs`): every tokenizer of the go-sqlite3 build. A
//! tokenizer it does not have (or arguments its xCreate refuses) means the table cannot be
//! opened in Go either; such a table gets the checks that need no tokenizer only.

mod porter;
mod tables;
mod tok;

use crate::Value;
use crate::eval::fts3aux;
use crate::eval::fts5vocab::{self, DETAIL_COLUMNS, DETAIL_FULL, DETAIL_NONE};
use tok::Tokenizer;

/// What the checks read: rows of a statement on this connection.
pub(crate) trait Db {
    fn rows(&self, sql: &str) -> Result<Vec<Vec<Value>>, crate::Error>;
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Null => None,
        Value::Integer(i) => Some(i.to_string().into_bytes()),
        Value::Real(r) => Some(crate::text::real_text(*r).into_bytes()),
        Value::Text(s) => Some(s.clone().into_bytes()),
        Value::Blob(b) => Some(b.clone()),
    }
}

fn int(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Integer(i)) => *i,
        Some(Value::Real(r)) => *r as i64,
        Some(Value::Text(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

/// `sqlite3Fts5GetVarint` (the full 9-byte form).
fn varint(b: &[u8], at: usize) -> (u64, usize) {
    let mut v: u64 = 0;
    for i in 0..8 {
        let c = b.get(at + i).copied().unwrap_or(0);
        v = (v << 7) | u64::from(c & 0x7f);
        if c & 0x80 == 0 {
            return (v, i + 1);
        }
    }
    let c = b.get(at + 8).copied().unwrap_or(0);
    ((v << 8) | u64::from(c), 9)
}

/// The report of one table, or None when the index matches.
pub(crate) fn check(
    db: &dyn Db,
    table: &str,
    module: &str,
    args: &[String],
) -> Result<Option<String>, crate::Error> {
    let lower = module.to_ascii_lowercase();
    let bad = match lower.as_str() {
        "fts5" => match fts5(db, table, args) {
            Err(Damage::Rowid(r)) => {
                return Ok(Some(format!(
                    "fts5: corruption found reading blob {r} from table \"{table}\""
                )));
            }
            Err(Damage::Iter(pg, seg)) => {
                return Ok(Some(format!(
                    "fts5: corruption on page {pg}, segment {seg}, table \"{table}\""
                )));
            }
            Err(Damage::Checksum) => {
                return Ok(Some(format!(
                    "fts5: checksum mismatch for table \"{table}\""
                )));
            }
            Err(Damage::Plain) => true,
            Ok(()) => false,
        },
        "fts3" | "fts4" => fts3(db, table, lower == "fts4", args),
        _ => return Ok(None),
    };
    Ok(bad.then(|| {
        let n = match lower.as_str() {
            "fts5" => "5",
            "fts4" => "4",
            _ => "3",
        };
        format!("malformed inverted index for FTS{n} table main.{table}")
    }))
}

/// fts5 table options (`sqlite3Fts5ConfigParse`).
struct Fts5Cfg {
    cols: Vec<bool>,
    content_normal: bool,
    columnsize: bool,
    detail: u8,
    prefix: Vec<usize>,
    tokenize: Vec<String>,
}

fn fts5_cfg(args: &[String]) -> Option<Fts5Cfg> {
    let mut c = Fts5Cfg {
        cols: Vec::new(),
        content_normal: true,
        columnsize: true,
        detail: DETAIL_FULL,
        prefix: Vec::new(),
        tokenize: Vec::new(),
    };
    for orig in args {
        let z = orig.as_bytes();
        let (one, p, _) = crate::vtab::fts5_gobble(z, 0)?;
        let mut p = crate::vtab::skip_ws(z, p);
        let option = z.get(p) == Some(&b'=');
        if option {
            p = crate::vtab::skip_ws(z, p + 1);
        }
        let two = if p < z.len() {
            crate::vtab::fts5_gobble(z, p).map(|(w, _, _)| w)
        } else {
            None
        };
        let one = String::from_utf8_lossy(&one).to_ascii_lowercase();
        if option {
            let arg = String::from_utf8_lossy(&two.unwrap_or_default()).into_owned();
            let is = |w: &str| w.starts_with(one.as_str()) && !one.is_empty();
            if is("prefix") {
                for n in arg.split([',', ' ']) {
                    if let Ok(v) = n.trim().parse::<usize>() {
                        c.prefix.push(v);
                    }
                }
            } else if is("tokenize") {
                c.tokenize = crate::vtab::fts5_tokenize_words(&arg)?;
            } else if is("content") {
                c.content_normal = false;
            } else if is("columnsize") {
                c.columnsize = arg != "0";
            } else if is("detail") {
                let a = arg.to_ascii_lowercase();
                c.detail = if !a.is_empty() && "none".starts_with(&a) {
                    DETAIL_NONE
                } else if !a.is_empty() && "columns".starts_with(&a) {
                    DETAIL_COLUMNS
                } else {
                    DETAIL_FULL
                };
            } else if is("locale") || is("tokendata") {
                // Values of a locale table are not plain text; tokendata tokens carry data
                // after a NUL: not checked here.
                if arg == "1" {
                    return None;
                }
            }
        } else {
            let unindexed = two.is_some_and(|t| t.eq_ignore_ascii_case(b"unindexed"));
            c.cols.push(unindexed);
        }
    }
    Some(c)
}

/// The fts5 `%_data` / `%_idx` reader for the index walk.
struct Fts5Store {
    data: std::collections::HashMap<i64, Vec<u8>>,
    idx: Vec<(i64, Vec<u8>, i64)>,
}

impl fts5vocab::Store for Fts5Store {
    fn data(&self, rowid: i64) -> Result<Vec<u8>, fts5vocab::Fail> {
        // fts5DataRead: a missing blob is FTS5_CORRUPT_ROWID.
        self.data
            .get(&rowid)
            .cloned()
            .ok_or(fts5vocab::Fail::CorruptRowid(rowid))
    }
    fn idx_page(&self, segid: i64) -> Result<Option<i64>, fts5vocab::Fail> {
        let key: &[u8] = b"0";
        Ok(self
            .idx
            .iter()
            .filter(|(s, t, _)| *s == segid && t.as_slice() <= key)
            .max_by(|a, b| a.1.cmp(&b.1))
            .map(|(_, _, p)| i64::from(*p as i32)))
    }
    fn idx_rows(&self, segid: i64) -> Result<Vec<(Vec<u8>, i64, bool)>, fts5vocab::Fail> {
        let mut v: Vec<(Vec<u8>, i64, bool)> = self
            .idx
            .iter()
            .filter(|(s, _, _)| *s == segid)
            .map(|(_, t, p)| (t.clone(), i64::from((*p >> 1) as i32), p & 1 == 1))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(v)
    }
}

/// `sqlite3Fts5IndexCharlenToBytelen`.
fn charlen_to_bytelen(p: &[u8], n_char: usize) -> usize {
    let mut n = 0usize;
    for i in 0..n_char {
        if n >= p.len() {
            return 0;
        }
        let c = p.get(n).copied().unwrap_or(0);
        n += 1;
        if c >= 0xc0 {
            if n >= p.len() {
                return 0;
            }
            while p.get(n).is_some_and(|&b| b & 0xc0 == 0x80) {
                n += 1;
                if n >= p.len() {
                    if i + 1 == n_char {
                        break;
                    }
                    return 0;
                }
            }
        }
    }
    n
}

/// How an fts5 index is damaged (the message SQLite's `pzErrmsg` gets).
enum Damage {
    /// `FTS5_CORRUPT`: `malformed inverted index ...`.
    Plain,
    /// `FTS5_CORRUPT_ROWID`.
    Rowid(i64),
    /// `FTS5_CORRUPT_ITER`.
    Iter(i64, i64),
    /// The index's checksum differs from the content's: `fts5: checksum mismatch ...`.
    Checksum,
}

impl From<fts5vocab::Fail> for Damage {
    fn from(f: fts5vocab::Fail) -> Damage {
        match f {
            fts5vocab::Fail::CorruptRowid(r) => Damage::Rowid(r),
            fts5vocab::Fail::CorruptIter(p, s) => Damage::Iter(p, s),
            _ => Damage::Plain,
        }
    }
}

/// `sqlite3Fts5StorageIntegrity`: Ok when the fts5 table's index matches.
fn fts5(db: &dyn Db, t: &str, args: &[String]) -> Result<(), Damage> {
    let Some(cfg) = fts5_cfg(args) else {
        return Ok(());
    };
    let ncol = cfg.cols.len();
    let tokenizer = Tokenizer::fts5(&cfg.tokenize).ok();
    let read = || -> Result<Fts5Store, crate::Error> {
        let mut data = std::collections::HashMap::new();
        for r in db.rows(&format!(
            "SELECT id, block FROM {}",
            quote(&format!("{t}_data"))
        ))? {
            if let Some(b) = r.get(1).and_then(bytes) {
                data.insert(int(r.first()), b);
            }
        }
        let mut idx = Vec::new();
        for r in db.rows(&format!(
            "SELECT segid, term, pgno FROM {}",
            quote(&format!("{t}_idx"))
        ))? {
            idx.push((
                int(r.first()),
                r.get(1).and_then(bytes).unwrap_or_default(),
                int(r.get(2)),
            ));
        }
        Ok(Fts5Store { data, idx })
    };
    let Ok(st) = read() else {
        return Err(Damage::Plain);
    };
    let use_cksum = cfg.content_normal && tokenizer.is_some();
    let mut cksum: u64 = 0;
    if cfg.content_normal {
        let Ok(rows) = db.rows(&format!("SELECT * FROM {}", quote(&format!("{t}_content")))) else {
            return Err(Damage::Plain);
        };
        let docsize: std::collections::HashMap<i64, Vec<u8>> = if cfg.columnsize {
            match db.rows(&format!(
                "SELECT id, sz FROM {}",
                quote(&format!("{t}_docsize"))
            )) {
                Ok(v) => v
                    .iter()
                    .map(|r| (int(r.first()), r.get(1).and_then(bytes).unwrap_or_default()))
                    .collect(),
                Err(_) => return Err(Damage::Plain),
            }
        } else {
            Default::default()
        };
        let mut totals = vec![0i64; ncol];
        for r in &rows {
            let rowid = int(r.first());
            let mut col_size = vec![0i64; ncol];
            if cfg.columnsize {
                // sqlite3Fts5StorageDocsize + fts5StorageDecodeSizeArray.
                let Some(b) = docsize.get(&rowid) else {
                    return Err(Damage::Plain);
                };
                let mut off = 0;
                for s in col_size.iter_mut() {
                    if off >= b.len() {
                        return Err(Damage::Plain);
                    }
                    let (v, k) = varint(b, off);
                    *s = i64::from(v as u32 as i32);
                    off += k;
                }
                if off != b.len() {
                    return Err(Damage::Plain);
                }
            }
            let Some(tk) = &tokenizer else {
                continue;
            };
            let mut termset_row: std::collections::HashSet<(usize, Vec<u8>)> = Default::default();
            for (i, &unindexed) in cfg.cols.iter().enumerate() {
                if unindexed {
                    continue;
                }
                let text = r.get(i + 1).and_then(bytes).unwrap_or_default();
                let mut termset_col: std::collections::HashSet<(usize, Vec<u8>)> =
                    Default::default();
                let mut sz: i64 = 0;
                for (tokv, colocated) in tk.tokens(&text) {
                    let token = tokv.get(..tokv.len().min(32768)).unwrap_or_default();
                    if !colocated || sz == 0 {
                        sz += 1;
                    }
                    let (pos, col) = match cfg.detail {
                        DETAIL_FULL => (sz - 1, i as i64),
                        DETAIL_COLUMNS => (i as i64, 0),
                        _ => (0, 0),
                    };
                    let set = match cfg.detail {
                        DETAIL_NONE => Some(&mut termset_row),
                        DETAIL_COLUMNS => Some(&mut termset_col),
                        _ => None,
                    };
                    let mut add =
                        |set: &mut Option<&mut std::collections::HashSet<(usize, Vec<u8>)>>,
                         ix: usize,
                         term: &[u8]| {
                            let fresh = match set {
                                Some(s) => s.insert((ix, term.to_vec())),
                                None => true,
                            };
                            if fresh {
                                cksum ^= fts5vocab::entry_cksum(rowid, col, pos, ix as i64, term);
                            }
                        };
                    let mut set = set;
                    add(&mut set, 0, token);
                    for (k, &nc) in cfg.prefix.iter().enumerate() {
                        let nb = charlen_to_bytelen(token, nc);
                        if nb > 0 {
                            add(&mut set, k + 1, token.get(..nb).unwrap_or_default());
                        }
                    }
                }
                if cfg.columnsize && col_size.get(i) != Some(&sz) {
                    return Err(Damage::Plain);
                }
                if let Some(x) = totals.get_mut(i) {
                    *x += sz;
                }
            }
        }
        // fts5StorageLoadTotals (the averages record, rowid 1).
        let Some(avg) = st.data.get(&1) else {
            return Err(Damage::Rowid(1));
        };
        let (n_total, mut off) = varint(avg, 0);
        let mut stored = vec![0i64; ncol];
        for s in stored.iter_mut() {
            if off >= avg.len() {
                break;
            }
            let (v, k) = varint(avg, off);
            *s = v as i64;
            off += k;
        }
        if tokenizer.is_some() && stored != totals {
            return Err(Damage::Plain);
        }
        if rows.len() as i64 != n_total as i64 {
            return Err(Damage::Plain);
        }
        if cfg.columnsize && docsize.len() as i64 != n_total as i64 {
            return Err(Damage::Plain);
        }
    }
    let ck2 = fts5vocab::index_cksum(&st, cfg.detail)?;
    if use_cksum && ck2 != cksum {
        // sqlite3Fts5IndexIntegrityCheck sets its own message for this one.
        return Err(Damage::Checksum);
    }
    Ok(())
}

/// `fts3ChecksumEntry`.
fn fts3_entry(term: &[u8], lang: i64, index: i64, docid: i64, col: i64, pos: i64) -> u64 {
    let mut r = docid as u64;
    for v in [lang, index, col, pos] {
        r = r.wrapping_add(r << 3).wrapping_add(v as u64);
    }
    for &c in term {
        r = r
            .wrapping_add(r << 3)
            .wrapping_add(i64::from(c as i8) as u64);
    }
    r
}

/// True when the fts3/fts4 table's index is damaged (`sqlite3Fts3IntegrityCheck`).
fn fts3(db: &dyn Db, t: &str, is_fts4: bool, args: &[String]) -> bool {
    // The table's options as fts3InitVtab reads them.
    let mut tokenizer = Tokenizer::fts3("simple", &[]).ok();
    let mut prefixes: Vec<usize> = Vec::new();
    let (mut content, mut langid): (Option<String>, Option<String>) = (None, None);
    let mut notindexed: Vec<String> = Vec::new();
    let mut cols: Vec<String> = Vec::new();
    let mut tok_seen = false;
    for z in args {
        let zb = z.as_bytes();
        if !tok_seen
            && zb.len() > 8
            && zb
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"tokenize"))
            && !zb
                .get(8)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c >= 0x80)
        {
            tok_seen = true;
            let spec = z.get(9..).unwrap_or_default().as_bytes();
            let mut words = Vec::new();
            let mut next = 0;
            while next < spec.len() {
                let Some((s, n)) = crate::vtab::fts3_next_token(spec, next) else {
                    break;
                };
                words.push(
                    String::from_utf8_lossy(&crate::vtab::fts3_dequote(
                        spec.get(s..s + n).unwrap_or_default(),
                    ))
                    .into_owned(),
                );
                next = s + n + 1;
            }
            let name = words.first().cloned().unwrap_or_default();
            tokenizer = Tokenizer::fts3(&name, words.get(1..).unwrap_or_default()).ok();
        } else if is_fts4 && z.contains('=') {
            let eq = z.find('=').unwrap_or(0);
            let key = z.get(..eq).unwrap_or_default().to_ascii_lowercase();
            let val = String::from_utf8_lossy(&crate::vtab::fts3_dequote(
                z.get(eq + 1..).unwrap_or_default().as_bytes(),
            ))
            .into_owned();
            match key.as_str() {
                "prefix" => {
                    prefixes = val
                        .split(',')
                        .filter_map(|p| p.trim().parse::<usize>().ok())
                        .filter(|&p| p > 0)
                        .collect();
                }
                "content" => content = Some(val),
                "languageid" => langid = Some(val),
                "notindexed" => notindexed.push(val),
                _ => {}
            }
        } else {
            let name = String::from_utf8_lossy(&crate::vtab::fts3_dequote(
                z.split_whitespace().next().unwrap_or_default().as_bytes(),
            ))
            .into_owned();
            cols.push(name);
        }
    }
    if cols.is_empty() {
        cols.push("content".into());
    }
    // Contentless (`content=''`): the index is walked (damage found there is reported), the
    // checksums are not compared.
    let contentless = content.as_deref() == Some("");
    let n_index = 1 + prefixes.len() as i64;
    // The index side: XOR of every entry of every language and index.
    let segdir = match db.rows(&format!(
        "SELECT level, idx, start_block, leaves_end_block, root FROM {}",
        quote(&format!("{t}_segdir"))
    )) {
        Ok(v) => v,
        Err(_) => return true,
    };
    let blocks: std::collections::HashMap<i64, Vec<u8>> = match db.rows(&format!(
        "SELECT blockid, block FROM {}",
        quote(&format!("{t}_segments"))
    )) {
        Ok(v) => v
            .iter()
            .filter_map(|r| r.get(1).and_then(bytes).map(|b| (int(r.first()), b)))
            .collect(),
        Err(_) => return true,
    };
    let block = |id: i64| blocks.get(&id).cloned().ok_or(fts3aux::Corrupt);
    let mut langs: Vec<i64> = segdir
        .iter()
        .map(|r| int(r.first()) / (fts3aux::MAXLEVEL * n_index))
        .collect();
    langs.sort_unstable();
    langs.dedup();
    let mut ck1: u64 = 0;
    for &lang in &langs {
        for ix in 0..n_index {
            let lo = (lang * n_index + ix) * fts3aux::MAXLEVEL;
            let hi = lo + fts3aux::MAXLEVEL - 1;
            let mut picked: Vec<&Vec<Value>> = segdir
                .iter()
                .filter(|r| (lo..=hi).contains(&int(r.first())))
                .collect();
            picked.sort_by(|a, b| {
                int(b.first())
                    .cmp(&int(a.first()))
                    .then(int(a.get(1)).cmp(&int(b.get(1))))
            });
            let segs = picked
                .iter()
                .map(|r| fts3aux::Segdir {
                    start_block: int(r.get(2)),
                    leaves_end_block: int(r.get(3)),
                    root: r.get(4).and_then(bytes),
                })
                .collect();
            let Ok(terms) = fts3aux::scan_doclists(segs, &block) else {
                return true;
            };
            for (term, dl) in terms {
                let mut i = 0usize;
                let (d, k) = varint(&dl, 0);
                let mut docid = d as i64;
                i += k;
                let (mut col, mut pos) = (0i64, 0u64);
                while i < dl.len() {
                    let (v, k) = varint(&dl, i);
                    i += k;
                    if i < dl.len() {
                        if v == 0 || v == 1 {
                            col = 0;
                            pos = 0;
                            if v == 1 {
                                let (c, k) = varint(&dl, i);
                                col = i64::from(c as u32 as i32);
                                i += k;
                            } else {
                                let (dv, k) = varint(&dl, i);
                                i += k;
                                docid = (docid as u64).wrapping_add(dv) as i64;
                            }
                        } else {
                            pos = pos.wrapping_add(v - 2);
                            if pos > 0x7FFF_FFFF {
                                return true;
                            }
                            ck1 ^= fts3_entry(&term, lang, ix, docid, col, pos as i64);
                        }
                    }
                }
            }
        }
    }
    // Without a tokenizer of this build the content side cannot be computed (Go cannot open
    // such a table either).
    let Some(tokenizer) = tokenizer else {
        return false;
    };
    if contentless {
        return false;
    }
    // The content side.
    let sql = match &content {
        None => format!("SELECT * FROM {}", quote(&format!("{t}_content"))),
        Some(ct) => {
            let mut s = "SELECT rowid".to_string();
            for c in &cols {
                s.push_str(", ");
                s.push_str(&quote(c));
            }
            if let Some(l) = &langid {
                s.push_str(", ");
                s.push_str(&quote(l));
            }
            format!("{s} FROM {}", quote(ct))
        }
    };
    let Ok(rows) = db.rows(&sql) else {
        return false;
    };
    let mut ck2: u64 = 0;
    for r in rows {
        let docid = int(r.first());
        let lang = if langid.is_some() {
            int(r.get(1 + cols.len()))
        } else {
            0
        };
        for (c, name) in cols.iter().enumerate() {
            if notindexed.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                continue;
            }
            let text = r.get(c + 1).and_then(bytes).unwrap_or_default();
            // The tokenizer reads the text up to its first NUL (nInput -1).
            let text = text.split(|&b| b == 0).next().unwrap_or_default();
            for (pos, (tokv, _)) in tokenizer.tokens(text).into_iter().enumerate() {
                ck2 ^= fts3_entry(&tokv, lang, 0, docid, c as i64, pos as i64);
                for (k, &np) in prefixes.iter().enumerate() {
                    if np <= tokv.len() {
                        ck2 ^= fts3_entry(
                            tokv.get(..np).unwrap_or_default(),
                            lang,
                            k as i64 + 1,
                            docid,
                            c as i64,
                            pos as i64,
                        );
                    }
                }
            }
        }
    }
    ck1 != ck2
}
