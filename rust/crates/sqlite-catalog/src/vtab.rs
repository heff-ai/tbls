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
}

fn unsupported(module: &str, why: impl std::fmt::Display) -> Error {
    Error::Unsupported(format!("virtual table module {module}: {why}"))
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
        "fts3" | "fts4" => fts3(&tab.name, module, args)?,
        "fts4aux" => fts4aux(args)?,
        "fts5" => fts5(schema, &tab.name, args, reader)?,
        "fts5vocab" => fts5vocab(args)?,
        "rtree" | "rtree_i32" => rtree(schema, &tab.name, args, lower == "rtree_i32", reader)?,
        "fts3tokenize" => {
            if !args.is_empty() {
                return Err(unsupported(module, "tokenizer arguments"));
            }
            "CREATE TABLE x(input, token, start, end, position)".to_string()
        }
        m if m.starts_with("pragma_")
            || matches!(m, "json_each" | "json_tree" | "jsonb_each" | "jsonb_tree") =>
        {
            return Err(unsupported(
                module,
                "eponymous module used as a declared table",
            ));
        }
        _ => return Err(module_error(format!("no such module: {module}"))),
    };
    declare(module, &decl)
}

/// `sqlite3_declare_vtab` + the HIDDEN processing of `vtabCallConstructor`.
fn declare(module: &str, decl: &str) -> Result<Vec<Column>, Error> {
    let def = match Parser::new(decl).and_then(|mut p| p.parse_schema_stmt()) {
        Ok(Stmt::Table(d)) => d,
        _ => {
            return Err(unsupported(
                module,
                format!("declaration does not parse: {decl}"),
            ));
        }
    };
    let t = build_table(&def, true, 0).map_err(|e| unsupported(module, e))?;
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

fn utf8(b: Vec<u8>, module: &str) -> Result<String, Error> {
    String::from_utf8(b).map_err(|_| unsupported(module, "invalid UTF-8"))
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
            for a in &args {
                if !matches!(
                    a.as_slice(),
                    b"remove_diacritics=0" | b"remove_diacritics=1" | b"remove_diacritics=2"
                ) {
                    return Err(unsupported(module, "unicode61 tokenizer arguments"));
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

fn fts3(table: &str, module: &str, args: &[String]) -> Result<String, Error> {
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
    if content.is_some() {
        compress = None;
        uncompress = None;
        if cols.is_empty() {
            return Err(unsupported(
                module,
                "content= without columns reads the content table",
            ));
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
    for n in &notindexed {
        if !names.iter().any(|c| c.len() == n.len() && stricmp(c, n)) {
            return Err(module_error(format!("no such column: {n}")));
        }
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
fn fts5_dequote(z: &[u8]) -> (Vec<u8>, usize) {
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
    let mut trigram_args: Option<usize> = None;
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
                    trigram_args = Some(words.len() - 1);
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
                if !["none", "full", "columns"].iter().any(|d| stricmp(d, &arg)) {
                    return Err(unsupported(M, "detail= value"));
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
        return Err(unsupported(M, "no columns"));
    }
    if trigram_args.is_some_and(|n| n > 0) {
        return Err(unsupported(M, "trigram tokenizer arguments"));
    }
    // sqlite3Fts5ConfigLoad: the %_config table must answer `SELECT k, v` with version 4 or 5.
    let cfg_name = format!("{table}_config");
    let Some(cfg) = schema.find_table(&cfg_name) else {
        return Err(unsupported(M, format!("missing {cfg_name}")));
    };
    if !matches!(cfg.kind, TabKind::Ordinary) {
        return Err(unsupported(
            M,
            format!("{cfg_name} is not an ordinary table"),
        ));
    }
    let (Some(k), Some(v)) = (cfg.col_index("k"), cfg.col_index("v")) else {
        return Err(unsupported(M, format!("{cfg_name} lacks k or v")));
    };
    let mut version: i64 = 0;
    for (_, row) in reader.rows(cfg)? {
        if let Some(Value::Text(key)) = row.get(k)
            && stricmp(key, "version")
        {
            version = match row.get(v) {
                Some(Value::Integer(i)) => *i,
                Some(Value::Null) | None => 0,
                _ => return Err(unsupported(M, "non-integer version")),
            };
        }
    }
    if version != 4 && version != 5 {
        return Err(unsupported(
            M,
            format!("fts5 file format version {version}"),
        ));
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
    let cols = declare(M, &sql)?;
    let _ = cols;
    let n_dim = n_dim2 / 2;
    if n_dim < 1 {
        return Err(module_error("Too few columns for an rtree table"));
    } else if n_dim2 > 10 {
        return Err(module_error("Too many columns for an rtree table"));
    } else if n_dim2 % 2 != 0 {
        return Err(module_error("Wrong number of columns for an rtree table"));
    }
    // getNodeSize + rtreeSqlInit: the shadow tables must be the ones rtree creates, and node 1
    // must be at least 448 bytes.
    let expect = |suffix: &str, names: &[String]| -> Result<&Table, Error> {
        let n = format!("{table}{suffix}");
        let t = schema
            .find_table(&n)
            .ok_or_else(|| unsupported(M, format!("missing {n}")))?;
        let got: Vec<&str> = t.cols.iter().map(|c| c.name.as_str()).collect();
        if !matches!(t.kind, TabKind::Ordinary)
            || t.ipkey != 0
            || got.len() != names.len()
            || got.iter().zip(names).any(|(a, b)| !stricmp(a, b))
        {
            return Err(unsupported(M, format!("unexpected {n}")));
        }
        Ok(t)
    };
    let node = expect("_node", &["nodeno".into(), "data".into()])?;
    let mut rowid_cols = vec!["rowid".to_string(), "nodeno".to_string()];
    for i in 0..n_aux {
        rowid_cols.push(format!("a{i}"));
    }
    expect("_rowid", &rowid_cols)?;
    expect("_parent", &["nodeno".into(), "parentnode".into()])?;
    let mut size = None;
    for (rowid, row) in reader.rows(node)? {
        if rowid == 1 {
            size = match row.get(1) {
                Some(Value::Blob(b)) => Some(b.len()),
                _ => None,
            };
        }
    }
    match size {
        Some(n) if n >= 448 => Ok(sql),
        _ => Err(unsupported(M, "node 1 missing or undersized")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fts3_declarations() {
        let d = fts3(
            "f3",
            "fts3",
            &["a TEXT".into(), "\"b c\"".into(), "tokenize=simple".into()],
        );
        assert_eq!(
            d.ok().as_deref(),
            Some("CREATE TABLE x('a', 'b c',  'f3' HIDDEN, docid HIDDEN, '__langid' HIDDEN)")
        );
        let d = fts3(
            "f4",
            "fts4",
            &[
                "x".into(),
                "y".into(),
                "languageid=\"lid\"".into(),
                "notindexed=y".into(),
            ],
        );
        assert!(d.is_ok_and(|s| s.ends_with("'lid' HIDDEN)")));
        assert!(
            matches!(fts3("f", "fts4", &["foo=1".into()]), Err(Error::Sqlite(m)) if m == "unrecognized parameter: foo=1")
        );
        assert!(fts3_prefix_ok("2,3") && !fts3_prefix_ok("x"));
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
