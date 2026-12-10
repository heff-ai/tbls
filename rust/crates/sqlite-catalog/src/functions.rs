//! The SQL functions of tbls' Go build (mattn/go-sqlite3 v1.14.53, SQLite 3.54.1, tags
//! `sqlite_fts5 sqlite_json1`), from its `pragma_function_list`: name, number of arguments
//! (-1 any, -3 one or more, -4 two or more), aggregate (`w`) or scalar (`s`), and flags.
//! The [`FUNCTIONS`] table is generated from `tests/fixtures/functions.tsv` by
//! `tests/fixtures/generator/genfuncs.py.txt`; the rest is hand-written.

/// `SQLITE_DIRECTONLY`.
pub const DIRECT_ONLY: u32 = 0x0008_0000;

/// One function definition (`FuncDef`) of the registry.
#[derive(Debug, Clone, Copy)]
pub struct FuncDef {
    pub name: &'static str,
    /// `xFinalize != 0`.
    pub is_agg: bool,
    pub flags: u32,
}

impl FuncDef {
    /// `SQLITE_FUNC_WINDOW`: the built-in window functions that are not plain aggregates.
    pub fn is_window(&self) -> bool {
        matches!(
            self.name,
            "row_number"
                | "dense_rank"
                | "rank"
                | "percent_rank"
                | "cume_dist"
                | "ntile"
                | "last_value"
                | "nth_value"
                | "first_value"
                | "lead"
                | "lag"
        )
    }

    /// `xValue != 0` (usable with OVER): every aggregate of this build.
    pub fn has_value(&self) -> bool {
        self.is_agg
    }

    /// `SQLITE_FUNC_UNLIKELY`.
    pub fn is_unlikely(&self) -> bool {
        matches!(self.name, "unlikely" | "likelihood" | "likely")
    }
}

/// `matchQuality` (encoding bonuses never change the choice among this build's functions).
fn quality(narg: i32, n: i32) -> u8 {
    if narg == n {
        return 4;
    }
    if narg >= 0 {
        return 0;
    }
    if narg < -2 && n < -2 - narg {
        return 0;
    }
    1
}

/// `sqlite3FindFunction(db, name, n, enc, 0)`; `n == -2` finds any function of that name.
pub fn find(name: &str, n: i32) -> Option<FuncDef> {
    let mut best: Option<(u8, FuncDef)> = None;
    for &(fname, narg, is_agg, flags) in FUNCTIONS {
        if !fname.eq_ignore_ascii_case(name) {
            continue;
        }
        let q = if n == -2 { 6 } else { quality(narg, n) };
        if q == 0 {
            continue;
        }
        if best.is_none_or(|(b, _)| q > b) {
            best = Some((
                q,
                FuncDef {
                    name: fname,
                    is_agg,
                    flags,
                },
            ));
        }
    }
    best.map(|(_, f)| f)
}

/// (name, narg, aggregate, flags)
pub const FUNCTIONS: &[(&str, i32, bool, u32)] = &[
    ("->", 2, false, 2099200),
    ("->>", 2, false, 2099200),
    ("abs", 1, false, 2099200),
    ("auth_enabled", 0, false, 2048),
    ("auth_user_add", 3, false, 2048),
    ("auth_user_change", 3, false, 2048),
    ("auth_user_delete", 1, false, 2048),
    ("authenticate", 2, false, 2048),
    ("avg", 1, true, 2097152),
    ("bm25", -1, false, 0),
    ("changes", 0, false, 2097152),
    ("char", -1, false, 2099200),
    ("coalesce", -4, false, 2099200),
    ("concat", -3, false, 2099200),
    ("concat_ws", -4, false, 2099200),
    ("count", 0, true, 2097152),
    ("count", 1, true, 2097152),
    ("cume_dist", 0, true, 2097152),
    ("current_date", 0, false, 2097152),
    ("current_time", 0, false, 2097152),
    ("current_timestamp", 0, false, 2097152),
    ("date", -1, false, 2099200),
    ("datetime", -1, false, 2099200),
    ("dense_rank", 0, true, 2097152),
    ("first_value", 1, true, 2097152),
    ("format", -1, false, 2099200),
    ("fts3_tokenizer", 1, false, 524288),
    ("fts3_tokenizer", 2, false, 524288),
    ("fts5", 1, false, 0),
    ("fts5_get_locale", -1, false, 0),
    ("fts5_insttoken", 1, false, 2097152),
    ("fts5_locale", 2, false, 3145728),
    ("fts5_source_id", 0, false, 2099200),
    ("glob", 2, false, 2099200),
    ("group_concat", 1, true, 2097152),
    ("group_concat", 2, true, 2097152),
    ("hex", 1, false, 2099200),
    ("highlight", -1, false, 0),
    ("if", -4, false, 2099200),
    ("ifnull", 2, false, 2099200),
    ("iif", -4, false, 2099200),
    ("instr", 2, false, 2099200),
    ("json", 1, false, 2099200),
    ("json_array", -1, false, 3147776),
    ("json_array_insert", -1, false, 3147776),
    ("json_array_length", 1, false, 2099200),
    ("json_array_length", 2, false, 2099200),
    ("json_error_position", 1, false, 2099200),
    ("json_extract", -1, false, 2099200),
    ("json_group_array", 1, true, 3147776),
    ("json_group_object", 2, true, 3147776),
    ("json_insert", -1, false, 3147776),
    ("json_object", -1, false, 3147776),
    ("json_patch", 2, false, 2099200),
    ("json_pretty", 1, false, 2099200),
    ("json_pretty", 2, false, 2099200),
    ("json_quote", 1, false, 3147776),
    ("json_remove", -1, false, 2099200),
    ("json_replace", -1, false, 3147776),
    ("json_set", -1, false, 3147776),
    ("json_type", 1, false, 2099200),
    ("json_type", 2, false, 2099200),
    ("json_valid", 1, false, 2099200),
    ("json_valid", 2, false, 2099200),
    ("jsonb", 1, false, 2099200),
    ("jsonb_array", -1, false, 3147776),
    ("jsonb_array_insert", -1, false, 3147776),
    ("jsonb_extract", -1, false, 2099200),
    ("jsonb_group_array", 1, true, 3147776),
    ("jsonb_group_object", 2, true, 3147776),
    ("jsonb_insert", -1, false, 3147776),
    ("jsonb_object", -1, false, 3147776),
    ("jsonb_patch", 2, false, 2099200),
    ("jsonb_remove", -1, false, 2099200),
    ("jsonb_replace", -1, false, 3147776),
    ("jsonb_set", -1, false, 3147776),
    ("julianday", -1, false, 2099200),
    ("lag", 1, true, 2097152),
    ("lag", 2, true, 2097152),
    ("lag", 3, true, 2097152),
    ("last_insert_rowid", 0, false, 2097152),
    ("last_value", 1, true, 2097152),
    ("lead", 1, true, 2097152),
    ("lead", 2, true, 2097152),
    ("lead", 3, true, 2097152),
    ("length", 1, false, 2099200),
    ("like", 2, false, 2099200),
    ("like", 3, false, 2099200),
    ("likelihood", 2, false, 2099200),
    ("likely", 1, false, 2099200),
    ("load_extension", 1, false, 524288),
    ("load_extension", 2, false, 524288),
    ("lower", 1, false, 2099200),
    ("ltrim", 1, false, 2099200),
    ("ltrim", 2, false, 2099200),
    ("match", 2, false, 0),
    ("matchinfo", 1, false, 0),
    ("matchinfo", 2, false, 0),
    ("max", -3, false, 2099200),
    ("max", 1, true, 2097152),
    ("min", -3, false, 2099200),
    ("min", 1, true, 2097152),
    ("nth_value", 2, true, 2097152),
    ("ntile", 1, true, 2097152),
    ("nullif", 2, false, 2099200),
    ("octet_length", 1, false, 2099200),
    ("offsets", 1, false, 0),
    ("optimize", 1, false, 0),
    ("percent_rank", 0, true, 2097152),
    ("printf", -1, false, 2099200),
    ("quote", 1, false, 2099200),
    ("random", 0, false, 2097152),
    ("randomblob", 1, false, 2097152),
    ("rank", 0, true, 2097152),
    ("replace", 3, false, 2099200),
    ("round", 1, false, 2099200),
    ("round", 2, false, 2099200),
    ("row_number", 0, true, 2097152),
    ("rtreecheck", -1, false, 0),
    ("rtreedepth", 1, false, 0),
    ("rtreenode", 2, false, 0),
    ("rtrim", 1, false, 2099200),
    ("rtrim", 2, false, 2099200),
    ("sign", 1, false, 2099200),
    ("snippet", -1, false, 0),
    ("sqlite_compileoption_get", 1, false, 2097152),
    ("sqlite_compileoption_used", 1, false, 2097152),
    ("sqlite_log", 2, false, 524288),
    ("sqlite_source_id", 0, false, 2097152),
    ("sqlite_version", 0, false, 2097152),
    ("strftime", -1, false, 2099200),
    ("string_agg", 2, true, 2097152),
    ("substr", 2, false, 2099200),
    ("substr", 3, false, 2099200),
    ("substring", 2, false, 2099200),
    ("substring", 3, false, 2099200),
    ("subtype", 1, false, 3147776),
    ("sum", 1, true, 2097152),
    ("time", -1, false, 2099200),
    ("timediff", 2, false, 2099200),
    ("total", 1, true, 2097152),
    ("total_changes", 0, false, 2097152),
    ("trim", 1, false, 2099200),
    ("trim", 2, false, 2099200),
    ("typeof", 1, false, 2099200),
    ("unhex", 1, false, 2099200),
    ("unhex", 2, false, 2099200),
    ("unicode", 1, false, 2099200),
    ("unistr", 1, false, 2099200),
    ("unistr_quote", 1, false, 2099200),
    ("unixepoch", -1, false, 2099200),
    ("unlikely", 1, false, 2099200),
    ("upper", 1, false, 2099200),
    ("zeroblob", 1, false, 2099200),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups() {
        assert!(find("MAX", 1).is_some_and(|f| f.is_agg));
        assert!(find("max", 2).is_some_and(|f| !f.is_agg));
        assert!(find("abs", 2).is_none() && find("abs", -2).is_some());
        assert!(find("coalesce", 1).is_none() && find("coalesce", 2).is_some());
        assert!(find("concat", 1).is_some() && find("concat", 0).is_none());
        assert!(find("sqrt", -2).is_none() && find("soundex", -2).is_none());
        assert!(find("auth_enabled", 0).is_some());
        assert!(find("load_extension", 1).is_some_and(|f| f.flags & DIRECT_ONLY != 0));
    }
}
