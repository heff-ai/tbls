//! The in-memory schema SQLite builds when it reads `sqlite_schema` (`sqlite3InitCallback`),
//! ported from build.c for what the catalog statements read: `sqlite3AddColumn`,
//! `sqlite3AddPrimaryKey`, `sqlite3CreateIndex`, `sqlite3CreateForeignKey`, `sqlite3EndTable`
//! and `convertToWithoutRowidTable`, with the consistency checks of schema loading.

use std::sync::Arc;

use crate::Error;
use crate::ast::{Expr, Select, SortItem};
use crate::file::{MasterRow, Value};
use crate::parser::{Action, Parser, Stmt, TableDef, oe};
use crate::token::{dequote, is_quote, tk};

pub const AFF_NONE: u8 = 0x40;
pub const AFF_BLOB: u8 = 0x41;
pub const AFF_TEXT: u8 = 0x42;
pub const AFF_NUMERIC: u8 = 0x43;
pub const AFF_INTEGER: u8 = 0x44;
pub const AFF_REAL: u8 = 0x45;
pub const AFF_FLEXNUM: u8 = 0x46;

/// `sqlite3StdType` / `sqlite3StdTypeAffinity`.
pub const STD_TYPE: [&str; 6] = ["ANY", "BLOB", "INT", "INTEGER", "REAL", "TEXT"];
pub const STD_AFF: [u8; 6] = [
    AFF_NUMERIC,
    AFF_BLOB,
    AFF_INTEGER,
    AFF_INTEGER,
    AFF_REAL,
    AFF_TEXT,
];
const COLTYPE_ANY: u8 = 1;
const COLTYPE_INTEGER: u8 = 4;

/// Index types (`SQLITE_IDXTYPE_*`).
pub const IDX_APPDEF: u8 = 0;
pub const IDX_UNIQUE: u8 = 1;
pub const IDX_PK: u8 = 2;
/// `XN_ROWID` / `XN_EXPR`.
pub const XN_EXPR: i32 = -2;

#[derive(Debug, Clone, Default)]
pub struct Column {
    pub name: String,
    /// Declared type text (`COLFLAG_HASTYPE`).
    pub typ: Option<String>,
    /// `eCType`: 1..=6 for the standard types, 0 otherwise.
    pub ectype: u8,
    pub affinity: u8,
    pub notnull: u8,
    /// DEFAULT text (the `TK_SPAN` token).
    pub dflt: Option<String>,
    pub primkey: bool,
    /// 0, 2 (VIRTUAL) or 3 (STORED).
    pub generated: u8,
    /// `COLFLAG_HIDDEN` (virtual table hidden column).
    pub hidden: bool,
    pub coll: Option<String>,
    /// `COLFLAG_UNIQUE`.
    pub unique: bool,
    /// `COLFLAG_NOEXPAND`.
    pub noexpand: bool,
}

impl Column {
    /// `sqlite3ColumnType(pCol, 0)`.
    pub fn decltype(&self) -> Option<String> {
        if let Some(t) = &self.typ {
            return Some(t.clone());
        }
        if self.ectype > 0 {
            return STD_TYPE
                .get(usize::from(self.ectype) - 1)
                .map(|s| (*s).to_string());
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct Index {
    pub name: String,
    /// `aiColumn` of the key columns.
    pub cols: Vec<i32>,
    pub colls: Vec<String>,
    /// The sort order of each key column (`aSortOrder`: DESC).
    pub descs: Vec<bool>,
    pub on_error: u8,
    pub idx_type: u8,
    pub partial: bool,
    pub tnum: u32,
}

#[derive(Debug, Clone)]
pub struct FKey {
    pub to: String,
    /// (`iFrom`, `zCol`).
    pub cols: Vec<(usize, Option<String>)>,
    pub on_delete: u8,
    pub on_update: u8,
}

#[derive(Debug, Clone)]
pub enum TabKind {
    Ordinary,
    View {
        select: Box<Select>,
        /// The column list of `CREATE VIEW v(a, b) AS ...`.
        cols: Option<Vec<String>>,
    },
    Virtual {
        module: String,
        args: Vec<String>,
    },
    /// A subquery, CTE or view result in a FROM clause (name resolution only).
    Ephemeral,
}

#[derive(Debug, Clone)]
pub struct Table {
    pub name: String,
    pub kind: TabKind,
    pub cols: Vec<Column>,
    pub ipkey: i32,
    pub has_pk: bool,
    pub autoinc: bool,
    pub without_rowid: bool,
    pub strict: bool,
    /// `TF_NoVisibleRowid`.
    pub no_visible_rowid: bool,
    /// Linked-list order: head first.
    pub indexes: Vec<Index>,
    /// Linked-list order: head (last declared) first.
    pub fks: Vec<FKey>,
    pub tnum: u32,
    /// `keyConf`.
    pub key_conf: u8,
    /// `iPkSortOrder`.
    pub pk_desc: bool,
    /// The expressions of the generated columns, in column order.
    pub gen_exprs: Vec<crate::ast::Expr>,
}

impl Table {
    pub fn new(name: String, kind: TabKind) -> Table {
        Table {
            name,
            kind,
            cols: Vec::new(),
            ipkey: -1,
            has_pk: false,
            autoinc: false,
            without_rowid: false,
            strict: false,
            no_visible_rowid: false,
            indexes: Vec::new(),
            fks: Vec::new(),
            tnum: 0,
            key_conf: 0,
            pk_desc: false,
            gen_exprs: Vec::new(),
        }
    }

    /// `sqlite3ColumnIndex`.
    pub fn col_index(&self, name: &str) -> Option<usize> {
        self.cols.iter().position(|c| stricmp(&c.name, name))
    }

    /// `sqlite3PrimaryKeyIndex`.
    pub fn pk_index(&self) -> Option<&Index> {
        self.indexes.iter().find(|i| i.idx_type == IDX_PK)
    }

    /// `VisibleRowid`.
    pub fn visible_rowid(&self) -> bool {
        !self.no_visible_rowid
    }
}

/// `sqlite3StrICmp` equality (ASCII case folding only).
pub fn stricmp(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// `sqlite3IsRowid`.
pub fn is_rowid(name: &str) -> bool {
    ["_ROWID_", "ROWID", "OID"].iter().any(|r| stricmp(r, name))
}

/// `sqlite3AffinityType`.
pub fn affinity_type(z: &str) -> u8 {
    let mut h: u32 = 0;
    let mut aff = AFF_NUMERIC;
    let w = |s: &[u8; 4]| -> u32 {
        (u32::from(s[0]) << 24) | (u32::from(s[1]) << 16) | (u32::from(s[2]) << 8) | u32::from(s[3])
    };
    for &c in z.as_bytes() {
        h = (h << 8).wrapping_add(u32::from(c.to_ascii_lowercase()));
        if h == w(b"char") || h == w(b"clob") || h == w(b"text") {
            aff = AFF_TEXT;
        } else if h == w(b"blob") && (aff == AFF_NUMERIC || aff == AFF_REAL) {
            aff = AFF_BLOB;
        } else if (h == w(b"real") || h == w(b"floa") || h == w(b"doub")) && aff == AFF_NUMERIC {
            aff = AFF_REAL;
        } else if h & 0x00FF_FFFF
            == (u32::from(b'i') << 16) | (u32::from(b'n') << 8) | u32::from(b't')
        {
            aff = AFF_INTEGER;
            break;
        }
    }
    aff
}

/// `sqlite3DequoteToken` (strip one level of quotes when no inner quote character appears).
fn dequote_token(s: &str) -> &str {
    let b = s.as_bytes();
    if b.len() < 2 || !b.first().copied().is_some_and(is_quote) {
        return s;
    }
    if b.get(1..b.len() - 1)
        .is_some_and(|inner| inner.iter().any(|&c| is_quote(c)))
    {
        return s;
    }
    s.get(1..s.len() - 1).unwrap_or(s)
}

/// `sqlite3ExprSkipCollate` + `sqlite3StringToId`: the column name of an index term written as
/// an identifier or a string, and the collation of the outermost COLLATE.
fn index_term(e: &Expr) -> (Option<&Expr>, Option<String>) {
    let coll = if e.op == tk::COLLATE_E {
        Some(e.token.clone())
    } else {
        None
    };
    let mut x = e;
    while x.op == tk::COLLATE_E {
        match &x.left {
            Some(l) => x = l,
            None => return (None, coll),
        }
    }
    (Some(x), coll)
}

/// `sqlite3CreateIndex` / `sqlite3AddPrimaryKey`: a term with NULLS FIRST/LAST is refused
/// ("FIRST" when the NULLS order is the default of the term's direction... as SQLite words it:
/// sortFlags 0 or 3).
fn nulls_error(items: &[crate::ast::SortItem]) -> Option<String> {
    items.iter().find(|i| i.nulls).map(|i| {
        format!(
            "unsupported use of NULLS {}",
            if i.desc == i.bignull { "FIRST" } else { "LAST" }
        )
    })
}

/// Building a table from its CREATE TABLE actions (or a virtual table's declaration).
pub struct Builder {
    pub tab: Table,
    in_vtab_decl: bool,
}

type BResult = Result<(), String>;

impl Builder {
    pub fn new(name: String, in_vtab_decl: bool) -> Builder {
        Builder {
            tab: Table::new(name, TabKind::Ordinary),
            in_vtab_decl,
        }
    }

    /// `sqlite3AddColumn`.
    fn add_column(&mut self, name_tok: &str, typ: Option<&str>) -> BResult {
        if self.tab.cols.len() + 1 > 2000 {
            return Err(format!("too many columns on {}", self.tab.name));
        }
        let mut st: &str = typ.unwrap_or("");
        if st.len() >= 16
            && st
                .get(st.len() - 6..)
                .is_some_and(|x| x.eq_ignore_ascii_case("always"))
        {
            st = st.get(..st.len() - 6).unwrap_or_default();
            st = st.trim_end_matches(|c: char| c.is_ascii() && crate::token::is_space(c as u8));
            if st.len() >= 9
                && st
                    .get(st.len() - 9..)
                    .is_some_and(|x| x.eq_ignore_ascii_case("generated"))
            {
                st = st.get(..st.len() - 9).unwrap_or_default();
                st = st.trim_end_matches(|c: char| c.is_ascii() && crate::token::is_space(c as u8));
            }
        }
        let mut ectype = 0u8;
        let mut affinity = AFF_BLOB;
        if st.len() >= 3 {
            st = dequote_token(st);
            for (i, s) in STD_TYPE.iter().enumerate() {
                if stricmp(st, s) {
                    st = "";
                    ectype = u8::try_from(i + 1).unwrap_or(0);
                    affinity = STD_AFF.get(i).copied().unwrap_or(AFF_BLOB);
                    break;
                }
            }
        }
        let name = dequote(dequote_token(name_tok));
        if self.tab.col_index(&name).is_some() {
            return Err(format!("duplicate column name: {name}"));
        }
        let mut col = Column {
            name,
            ectype,
            affinity,
            ..Default::default()
        };
        if !st.is_empty() {
            let t = dequote(st);
            col.affinity = affinity_type(&t);
            col.typ = Some(t);
        }
        self.tab.cols.push(col);
        Ok(())
    }

    fn last_col(&mut self) -> Result<&mut Column, String> {
        self.tab
            .cols
            .last_mut()
            .ok_or_else(|| "no column".to_string())
    }

    /// `sqlite3CreateIndex` for a PRIMARY KEY or UNIQUE constraint (`pTblName == 0`).
    /// `desc`: the sort order of a column constraint's index (`list` None; a column
    /// PRIMARY KEY DESC of a table whose key is not the rowid).
    fn create_auto_index(
        &mut self,
        list: Option<&[SortItem]>,
        on_error: u8,
        idx_type: u8,
        desc: bool,
    ) -> BResult {
        let r = self.create_auto_index_inner(list, on_error, idx_type, desc);
        reorder_replace(&mut self.tab.indexes);
        r
    }

    fn create_auto_index_inner(
        &mut self,
        list: Option<&[SortItem]>,
        on_error: u8,
        idx_type: u8,
        desc: bool,
    ) -> BResult {
        if self.in_vtab_decl && idx_type != IDX_PK {
            return Ok(());
        }
        if let Some(m) = list.and_then(nulls_error) {
            return Err(m);
        }
        let n = self.tab.indexes.len() + 1;
        let name = format!("sqlite_autoindex_{}_{}", self.tab.name, n);
        let mut cols = Vec::new();
        let mut colls = Vec::new();
        let mut descs = Vec::new();
        match list {
            None => {
                let last = self.tab.cols.len().checked_sub(1).ok_or("no column")?;
                if let Some(c) = self.tab.cols.get_mut(last) {
                    c.unique = true;
                }
                cols.push(i32::try_from(last).map_err(|e| e.to_string())?);
                descs.push(desc);
                colls.push(
                    self.tab
                        .cols
                        .get(last)
                        .and_then(|c| c.coll.clone())
                        .unwrap_or_else(|| "BINARY".into()),
                );
            }
            Some(items) => {
                if items.len() > 2000 {
                    return Err("too many columns in index".into());
                }
                for it in items {
                    let (term, coll) = index_term(&it.expr);
                    let Some(term) = term else {
                        return Err("bad index term".into());
                    };
                    // sqlite3ResolveSelfReference(NC_IdxExpr): a bare name must be a column.
                    let j = match term.op {
                        tk::ID | tk::STRING => match self.tab.col_index(&term.token) {
                            Some(j) => j,
                            // A double-quoted name that is no column is a string (DQS).
                            None if term.op == tk::ID && term.has(crate::ast::ep::DBL_QUOTED) => {
                                return Err(
                                    "expressions prohibited in PRIMARY KEY and UNIQUE constraints"
                                        .into(),
                                );
                            }
                            None => return Err(format!("no such column: {}", term.token)),
                        },
                        _ => {
                            return Err(
                                "expressions prohibited in PRIMARY KEY and UNIQUE constraints"
                                    .into(),
                            );
                        }
                    };
                    cols.push(i32::try_from(j).map_err(|e| e.to_string())?);
                    descs.push(it.desc);
                    let c = coll
                        .or_else(|| self.tab.cols.get(j).and_then(|c| c.coll.clone()))
                        .unwrap_or_else(|| "BINARY".into());
                    colls.push(c);
                }
            }
        }
        // An identical earlier PRIMARY KEY / UNIQUE index absorbs this one.
        for idx in self.tab.indexes.iter_mut() {
            if idx.cols.len() != cols.len() {
                continue;
            }
            if idx.cols.iter().zip(&cols).all(|(a, b)| a == b)
                && idx.colls.iter().zip(&colls).all(|(a, b)| stricmp(a, b))
            {
                if idx.on_error != on_error {
                    if !(idx.on_error == oe::DEFAULT || on_error == oe::DEFAULT) {
                        return Err("conflicting ON CONFLICT clauses specified".into());
                    }
                    if idx.on_error == oe::DEFAULT {
                        idx.on_error = on_error;
                    }
                }
                if idx_type == IDX_PK {
                    idx.idx_type = IDX_PK;
                }
                return Ok(());
            }
        }
        self.tab.indexes.insert(
            0,
            Index {
                name,
                cols,
                colls,
                descs,
                on_error,
                idx_type,
                partial: false,
                tnum: 0,
            },
        );
        Ok(())
    }

    /// `sqlite3AddPrimaryKey`.
    fn add_primary_key(
        &mut self,
        list: Option<&[SortItem]>,
        on_error: u8,
        autoinc: bool,
        desc: bool,
    ) -> BResult {
        if self.tab.has_pk {
            return Err(format!(
                "table \"{}\" has more than one primary key",
                self.tab.name
            ));
        }
        self.tab.has_pk = true;
        let mut icol: Option<usize> = None;
        let n_term;
        match list {
            None => {
                let last = self.tab.cols.len().checked_sub(1).ok_or("no column")?;
                self.make_pk(last)?;
                icol = Some(last);
                n_term = 1;
            }
            Some(items) => {
                n_term = items.len();
                for it in items {
                    let (term, _) = index_term(&it.expr);
                    if let Some(term) = term
                        && matches!(term.op, tk::ID | tk::STRING)
                        && let Some(j) = self.tab.col_index(&term.token)
                    {
                        self.make_pk(j)?;
                        icol = Some(j);
                    }
                }
            }
        }
        let ipk_col = icol
            .and_then(|j| self.tab.cols.get(j))
            .filter(|c| c.ectype == COLTYPE_INTEGER);
        if n_term == 1 && ipk_col.is_some() && !desc {
            if let Some(m) = list.and_then(nulls_error) {
                return Err(m);
            }
            self.tab.ipkey = icol.and_then(|j| i32::try_from(j).ok()).unwrap_or(-1);
            self.tab.key_conf = on_error;
            self.tab.autoinc = autoinc;
            if let Some(l) = list {
                self.tab.pk_desc = l.first().is_some_and(|i| i.desc);
            }
            Ok(())
        } else if autoinc {
            Err("AUTOINCREMENT is only allowed on an INTEGER PRIMARY KEY".into())
        } else {
            self.create_auto_index(list, on_error, IDX_PK, desc)
        }
    }

    fn make_pk(&mut self, j: usize) -> BResult {
        let c = self.tab.cols.get_mut(j).ok_or("no column")?;
        c.primkey = true;
        if c.generated != 0 {
            return Err("generated columns cannot be part of the PRIMARY KEY".into());
        }
        Ok(())
    }

    fn apply(&mut self, a: &Action) -> BResult {
        match a {
            Action::Column { name, ty } => self.add_column(name, ty.as_deref()),
            Action::NotNull(oc) => {
                self.last_col()?.notnull = *oc;
                Ok(())
            }
            Action::Default(text, constant) => {
                let c = self.last_col()?;
                if !constant {
                    return Err(format!(
                        "default value of column [{}] is not constant",
                        c.name
                    ));
                }
                if c.generated != 0 {
                    return Err("cannot use DEFAULT on a generated column".into());
                }
                c.dflt = Some(text.clone());
                Ok(())
            }
            Action::PrimaryKey {
                list,
                on_error,
                autoinc,
                desc,
            } => self.add_primary_key(list.as_deref(), *on_error, *autoinc, *desc),
            Action::Unique { list, on_error } => {
                self.create_auto_index(list.as_deref(), *on_error, IDX_UNIQUE, false)
            }
            Action::Collate(name) => {
                let i = self.tab.cols.len().checked_sub(1).ok_or("no column")?;
                if let Some(c) = self.tab.cols.get_mut(i) {
                    c.coll = Some(name.clone());
                }
                let ii = i32::try_from(i).map_err(|e| e.to_string())?;
                for idx in self.tab.indexes.iter_mut() {
                    if idx.cols.first() == Some(&ii)
                        && let Some(first) = idx.colls.first_mut()
                    {
                        *first = name.clone();
                    }
                }
                Ok(())
            }
            Action::Generated(ty) => {
                if self.in_vtab_decl {
                    return Err("virtual tables cannot use computed columns".into());
                }
                let c = self.last_col()?;
                if c.dflt.is_some() {
                    return Err(format!("error in generated column \"{}\"", c.name));
                }
                let mut g = 2;
                if let Some(t) = ty {
                    if t.eq_ignore_ascii_case("stored") {
                        g = 3;
                    } else if !t.eq_ignore_ascii_case("virtual") {
                        return Err(format!("error in generated column \"{}\"", c.name));
                    }
                }
                c.generated = g;
                if c.primkey {
                    return Err("generated columns cannot be part of the PRIMARY KEY".into());
                }
                Ok(())
            }
            Action::ForeignKey {
                from,
                to,
                to_cols,
                flags,
            } => self.create_foreign_key(from.as_deref(), to, to_cols.as_deref(), *flags),
        }
    }

    /// `sqlite3CreateForeignKey`.
    fn create_foreign_key(
        &mut self,
        from: Option<&[String]>,
        to: &str,
        to_cols: Option<&[String]>,
        flags: u32,
    ) -> BResult {
        if self.in_vtab_decl {
            return Ok(());
        }
        let cols: Vec<(usize, Option<String>)> = match from {
            None => {
                let last = self.tab.cols.len().checked_sub(1).ok_or("no column")?;
                if let Some(tc) = to_cols
                    && tc.len() != 1
                {
                    let name = self
                        .tab
                        .cols
                        .get(last)
                        .map(|c| c.name.clone())
                        .unwrap_or_default();
                    return Err(format!(
                        "foreign key on {name} should reference only one column of table {to}"
                    ));
                }
                vec![(last, to_cols.and_then(|t| t.first().cloned()))]
            }
            Some(f) => {
                if let Some(tc) = to_cols
                    && tc.len() != f.len()
                {
                    return Err("number of columns in foreign key does not match the number of columns in the referenced table".into());
                }
                let mut v = Vec::new();
                for (i, name) in f.iter().enumerate() {
                    let j = self.tab.col_index(name).ok_or_else(|| {
                        format!("unknown column \"{name}\" in foreign key definition")
                    })?;
                    v.push((j, to_cols.and_then(|t| t.get(i).cloned())));
                }
                v
            }
        };
        self.tab.fks.insert(
            0,
            FKey {
                to: dequote(to),
                cols,
                on_delete: u8::try_from(flags & 0xff).unwrap_or(0),
                on_update: u8::try_from((flags >> 8) & 0xff).unwrap_or(0),
            },
        );
        Ok(())
    }

    /// `sqlite3EndTable` (with `convertToWithoutRowidTable`).
    pub fn end_table(&mut self, without_rowid: bool, strict: bool) -> BResult {
        if strict {
            self.tab.strict = true;
            let ipk = self.tab.ipkey;
            for (k, c) in self.tab.cols.iter_mut().enumerate() {
                if c.ectype == 0 {
                    return Err(match &c.typ {
                        Some(t) => format!(
                            "unknown datatype for {}.{}: \"{}\"",
                            self.tab.name, c.name, t
                        ),
                        None => format!("missing datatype for {}.{}", self.tab.name, c.name),
                    });
                } else if c.ectype == COLTYPE_ANY {
                    c.affinity = AFF_BLOB;
                }
                if c.primkey && i32::try_from(k).ok() != Some(ipk) && c.notnull == oe::NONE {
                    c.notnull = oe::ABORT;
                }
            }
        }
        if without_rowid {
            if self.tab.autoinc {
                return Err("AUTOINCREMENT not allowed on WITHOUT ROWID tables".into());
            }
            if !self.tab.has_pk {
                return Err(format!("PRIMARY KEY missing on table {}", self.tab.name));
            }
            self.tab.without_rowid = true;
            self.tab.no_visible_rowid = true;
            self.convert_to_without_rowid()?;
        }
        if !self.in_vtab_decl
            && !self.tab.cols.is_empty()
            && self.tab.cols.iter().all(|c| c.generated != 0)
        {
            return Err("must have at least one non-generated column".into());
        }
        Ok(())
    }

    fn convert_to_without_rowid(&mut self) -> BResult {
        for c in self.tab.cols.iter_mut() {
            if c.primkey && c.notnull == oe::NONE {
                c.notnull = oe::ABORT;
            }
        }
        if self.tab.ipkey >= 0 {
            let name = self
                .tab
                .cols
                .get(usize::try_from(self.tab.ipkey).unwrap_or(usize::MAX))
                .map(|c| c.name.clone())
                .unwrap_or_default();
            self.tab.ipkey = -1;
            let item = SortItem {
                expr: Expr::new(tk::ID, name),
                desc: self.tab.pk_desc,
                ..Default::default()
            };
            let kc = self.tab.key_conf;
            self.create_auto_index(Some(std::slice::from_ref(&item)), kc, IDX_PK, false)?;
        } else if let Some(pk) = self.tab.indexes.iter_mut().find(|i| i.idx_type == IDX_PK) {
            let mut cols: Vec<i32> = Vec::new();
            let mut colls: Vec<String> = Vec::new();
            let mut descs: Vec<bool> = Vec::new();
            for (k, (c, cl)) in pk.cols.iter().zip(pk.colls.iter()).enumerate() {
                if !cols
                    .iter()
                    .zip(&colls)
                    .any(|(x, y)| x == c && stricmp(y, cl))
                {
                    cols.push(*c);
                    colls.push(cl.clone());
                    descs.push(pk.descs.get(k).copied().unwrap_or(false));
                }
            }
            pk.cols = cols;
            pk.colls = colls;
            pk.descs = descs;
        } else {
            return Err("PRIMARY KEY missing".into());
        }
        let tnum = self.tab.tnum;
        if let Some(pk) = self.tab.indexes.iter_mut().find(|i| i.idx_type == IDX_PK) {
            pk.tnum = tnum;
        }
        Ok(())
    }
}

/// "Ensure all REPLACE indexes on pTab are at the end of the pIndex list."
fn reorder_replace(v: &mut [Index]) {
    if let Some(p) = v.iter().position(|i| i.on_error == oe::REPLACE) {
        let mut j = p;
        while j + 1 < v.len() && v.get(j + 1).is_some_and(|i| i.on_error != oe::REPLACE) {
            v.swap(j, j + 1);
            j += 1;
        }
    }
}

/// Build a table from a parsed CREATE TABLE.
pub fn build_table(def: &TableDef, in_vtab_decl: bool, tnum: u32) -> Result<Table, String> {
    let mut b = Builder::new(def.name.clone(), in_vtab_decl);
    b.tab.tnum = tnum;
    for a in &def.actions {
        b.apply(a)?;
    }
    b.end_table(def.without_rowid, def.strict)?;
    Ok(b.tab)
}

/// A trigger (only what the schema checks need).
#[derive(Debug, Clone)]
pub struct Trigger {
    pub name: String,
}

/// The loaded schema of the main database.
#[derive(Debug, Clone, Default)]
pub struct Schema {
    /// Tables, views and virtual tables in load order.
    pub tables: Vec<Arc<Table>>,
    pub triggers: Vec<Trigger>,
}

impl Schema {
    /// `sqlite3FindTable` in the main schema (the temp schema is empty).
    pub fn find_table(&self, name: &str) -> Option<&Arc<Table>> {
        self.tables.iter().find(|t| stricmp(&t.name, name))
    }

    /// `sqlite3FindIndex`.
    pub fn find_index(&self, name: &str) -> Option<(&Arc<Table>, &Index)> {
        for t in &self.tables {
            if let Some(i) = t.indexes.iter().find(|i| stricmp(&i.name, name)) {
                return Some((t, i));
            }
        }
        None
    }

    fn find_table_mut(&mut self, name: &str) -> Option<&mut Table> {
        self.tables
            .iter_mut()
            .find(|t| stricmp(&t.name, name))
            .map(Arc::make_mut)
    }
}

/// A broken invariant of the schema builder (the parser never builds such a statement).
fn corrupt(name: &str, why: impl std::fmt::Display) -> Error {
    Error::Internal(format!("schema statement {name}: {why}"))
}

/// An error SQLite reports (exactly) while preparing a schema statement during the load: the
/// detail `corruptSchema` appends ("" for the errors that leave it to corruptSchema).
fn sql_err(why: impl Into<String>) -> Error {
    Error::Sqlite(why.into())
}

/// `corruptSchema`: "malformed database schema (NAME)" plus " - DETAIL" when there is one.
fn malformed(name: Option<&str>, extra: &str) -> Error {
    let name = name.unwrap_or("?");
    if extra.is_empty() {
        Error::Sqlite(format!("malformed database schema ({name})"))
    } else {
        Error::Sqlite(format!("malformed database schema ({name}) - {extra}"))
    }
}

/// `sqlite3_column_text` of a schema column as `sqlite3InitCallback` gets it: a C string (cut
/// at the first NUL), or NULL. A REAL (`%!.15g`) and a BLOB in a UTF-16 database are not
/// ported.
fn argv(v: &Value, utf16: Option<bool>) -> Result<Option<String>, Error> {
    let cut = |s: &str| s.split('\0').next().unwrap_or_default().to_string();
    Ok(match v {
        Value::Null => None,
        Value::Integer(i) => Some(i.to_string()),
        Value::Text(s) => Some(cut(s)),
        // The blob's bytes as text in the database encoding.
        // sqlite3_value_text of a BLOB: its bytes as text in the database encoding,
        // translated to UTF-8 (an odd trailing byte of UTF-16 is dropped).
        Value::Blob(b) if utf16.is_some() => {
            let u8s = crate::text::utf16_to_utf8(b, utf16 == Some(true));
            Some(cut(&crate::text::from_go_bytes(&u8s)))
        }
        Value::Blob(b) => Some(cut(&crate::text::from_go_bytes(b))),
        // sqlite3_value_text of a REAL: `%!.15g`.
        Value::Real(f) => Some(crate::text::real_text(*f)),
    })
}

/// `sqlite3GetUInt32`.
fn get_uint32(z: &str) -> Option<u32> {
    let b = z.as_bytes();
    let mut v: u64 = 0;
    let mut i = 0;
    while let Some(c) = b.get(i).filter(|c| c.is_ascii_digit()) {
        v = v * 10 + u64::from(c - b'0');
        if v > 4_294_967_296 {
            return None;
        }
        i += 1;
    }
    if i == 0 || i != b.len() {
        return None;
    }
    Some(v as u32)
}

/// Load the schema from the rows of `sqlite_schema` (rowid order), as `sqlite3InitOne` and
/// `sqlite3InitCallback` do. `mx_page` is the database size in pages. The first row SQLite
/// reports as a malformed schema decides the error (`corruptSchema` keeps its first message);
/// every message is SQLite's.
pub fn load(rows: &[MasterRow], mx_page: u32, encoding: u32) -> Result<Schema, Error> {
    let mut schema = Schema::default();
    // UTF-16 database: big-endian (3) or little-endian (2).
    let utf16 = matches!(encoding, 2 | 3).then_some(encoding == 3);
    for row in rows {
        let ty = argv(&row.typ, utf16)?;
        let name = argv(&row.name, utf16)?;
        let tbl = argv(&row.tbl_name, utf16)?;
        let root = argv(&row.rootpage, utf16)?;
        let sql = argv(&row.sql, utf16)?;
        let nm = name.as_deref();
        let Some(root) = root else {
            return Err(malformed(nm, ""));
        };
        match sql.as_deref() {
            Some(s)
                if s.as_bytes()
                    .get(..2)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"cr")) =>
            {
                let tnum = get_uint32(&root);
                // The bad root page is reported, but the statement is still prepared.
                let bad_root = match tnum {
                    None => true,
                    Some(t) => t > mx_page && mx_page > 0,
                };
                let r = load_stmt(
                    &mut schema,
                    ty.as_deref(),
                    nm,
                    tbl.as_deref(),
                    tnum.unwrap_or(0),
                    s,
                );
                if bad_root {
                    return Err(malformed(nm, "invalid rootpage"));
                }
                match r {
                    Ok(()) => {}
                    Err(Error::Sqlite(m)) if m == crate::parser::TRAILING => {
                        return Err(malformed(nm, ""));
                    }
                    Err(Error::Sqlite(m)) => return Err(malformed(nm, &m)),
                    Err(e) => return Err(e),
                }
            }
            Some(s) if !s.is_empty() => return Err(malformed(nm, "")),
            _ if nm.is_none() => return Err(malformed(nm, "")),
            _ => {
                // An index created for a PRIMARY KEY or UNIQUE constraint: record its root page.
                let iname = nm.unwrap_or_default();
                let Some(t) = schema
                    .tables
                    .iter_mut()
                    .find(|t| t.indexes.iter().any(|i| stricmp(&i.name, iname)))
                else {
                    return Err(malformed(nm, "orphan index"));
                };
                let t = Arc::make_mut(t);
                let tnum = get_uint32(&root);
                let bad = match tnum {
                    None => true,
                    Some(r) => {
                        r < 2
                            || r > mx_page
                            || t.indexes
                                .iter()
                                .any(|i| i.tnum == r && !stricmp(&i.name, iname))
                    }
                };
                if let Some(i) = t.indexes.iter_mut().find(|i| stricmp(&i.name, iname)) {
                    i.tnum = tnum.unwrap_or(0);
                }
                if bad {
                    return Err(malformed(nm, "invalid rootpage"));
                }
            }
        }
    }
    Ok(schema)
}

/// Build errors of build.c reported with their own text while the schema loads (the others
/// are reported as a malformed schema, `corruptSchema`).
fn exact_build_error(m: &str) -> bool {
    const EXACT: &[&str] = &[
        "too many columns on ",
        "duplicate column name: ",
        "table \"",
        "AUTOINCREMENT is only allowed on an INTEGER PRIMARY KEY",
        "generated columns cannot be part of the PRIMARY KEY",
        "cannot use DEFAULT on a generated column",
        "virtual tables cannot use computed columns",
        "error in generated column \"",
        "foreign key on ",
        "number of columns in foreign key does not match",
        "unknown column \"",
        "AUTOINCREMENT not allowed on WITHOUT ROWID tables",
        "PRIMARY KEY missing on table ",
        "must have at least one non-generated column",
        "default value of column [",
        "conflicting ON CONFLICT clauses specified",
        "unknown datatype for ",
        "cannot use default on a generated column",
        "no such column: ",
        "expressions prohibited in PRIMARY KEY and UNIQUE constraints",
        "unsupported use of NULLS ",
        "too many columns in index",
    ];
    EXACT.iter().any(|p| m.starts_with(p))
}

/// `sqlite3Prepare` of one schema statement during the load (`db->init.busy`): Ok, or the
/// error `sqlite3_errmsg` gives (`Error::Sqlite`, "" when corruptSchema adds no detail).
fn load_stmt(
    schema: &mut Schema,
    ty: Option<&str>,
    name: Option<&str>,
    tbl: Option<&str>,
    root: u32,
    sql: &str,
) -> Result<(), Error> {
    // sqlite3_stricmp with NULL arguments (NULL equals only NULL).
    let eq = |a: Option<&str>, b: &str| a.is_some_and(|a| stricmp(a, b));
    let name_s = name.unwrap_or_default();
    let mut parser = match Parser::new(sql) {
        Ok(p) => p,
        Err(e) => return Err(sql_err(e)),
    };
    let parsed = parser.parse_schema_stmt();
    let stmt = match parsed {
        Ok(s) => s,
        Err(e) if e == crate::parser::TRAILING => return Err(sql_err(e)),
        Err(e) if e == crate::parser::CTAS => {
            // sqlite3StartTable's checks, then sqlite3EndTable's empty error message.
            let Some(h) = parser.header.clone() else {
                return Err(sql_err(""));
            };
            if h.db.is_some() {
                return Err(sql_err("corrupt database"));
            }
            if !(eq(ty, "table") && eq(name, &h.name) && eq(tbl, &h.name)) {
                return Err(sql_err(""));
            }
            if let Some(t) = schema.find_table(&h.name) {
                if parser.had_if_not_exists() {
                    return Ok(());
                }
                let what = if matches!(t.kind, TabKind::View { .. } | TabKind::Ephemeral) {
                    "view"
                } else {
                    "table"
                };
                return Err(sql_err(format!(
                    "{what} {} already exists",
                    parser.raw_name()
                )));
            }
            if schema.find_index(&h.name).is_some() {
                return Err(sql_err(format!(
                    "there is already an index named {}",
                    h.name
                )));
            }
            return Err(sql_err(""));
        }
        Err(e) => {
            // The syntax error is SQLite's unless an action that ran earlier in the parse
            // (sqlite3StartTable, sqlite3BeginTrigger, the column definitions) failed first.
            let Some(h) = parser.header.clone() else {
                return Err(sql_err(e));
            };
            if h.db.is_some() {
                return Err(sql_err("corrupt database"));
            }
            if h.kind == "trigger" {
                // sqlite3BeginTrigger ran without error: the syntax error of the body.
                return Err(sql_err(e));
            }
            if !(eq(ty, "table") && eq(name, &h.name) && eq(tbl, &h.name)) {
                return Err(sql_err(""));
            }
            // sqlite3StartTable ran when the name was followed by "(": its "already exists"
            // checks come before the syntax error.
            if let Some(t) = schema.find_table(&h.name) {
                if !parser.had_if_not_exists() {
                    let what = if matches!(t.kind, TabKind::View { .. } | TabKind::Ephemeral) {
                        "view"
                    } else {
                        "table"
                    };
                    return Err(sql_err(format!(
                        "{what} {} already exists",
                        parser.raw_name()
                    )));
                }
                return Err(sql_err(e));
            }
            if schema.find_index(&h.name).is_some() {
                return Err(sql_err(format!(
                    "there is already an index named {}",
                    h.name
                )));
            }
            if !parser.partial_actions.is_empty() {
                let mut b = Builder::new(h.name.clone(), false);
                for a in &parser.partial_actions {
                    if let Err(m) = b.apply(a) {
                        return Err(if exact_build_error(&m) {
                            sql_err(m)
                        } else {
                            corrupt(name_s, m)
                        });
                    }
                }
            }
            return Err(sql_err(e));
        }
    };
    let if_not_exists = parser.had_if_not_exists();
    let raw_name = parser.raw_name().to_string();
    // sqlite3CheckObjectName during init: type, name and tbl_name must match the SQL.
    let check = |want_ty: &str, obj: &str, parent: &str| -> Result<(), Error> {
        if eq(ty, want_ty) && eq(name, obj) && eq(tbl, parent) {
            Ok(())
        } else {
            Err(sql_err(""))
        }
    };
    // sqlite3StartTable's "already exists" checks.
    let start_table = |schema: &Schema, tname: &str| -> Result<bool, Error> {
        if let Some(t) = schema.find_table(tname) {
            if if_not_exists {
                // noErr: nothing is created and nothing is reported.
                return Ok(false);
            }
            let what = if matches!(t.kind, TabKind::View { .. } | TabKind::Ephemeral) {
                "view"
            } else {
                "table"
            };
            return Err(sql_err(format!("{what} {raw_name} already exists")));
        }
        if schema.find_index(tname).is_some() {
            return Err(sql_err(format!("there is already an index named {tname}")));
        }
        Ok(true)
    };
    let name = name_s;
    match stmt {
        Stmt::Table(def) => {
            // TEMP in main's sqlite_schema: the table loads into main (db->init.iDb).
            let _ = def.temp;
            if def.db.is_some() {
                return Err(sql_err("corrupt database"));
            }
            if root == 1 {
                // sqlite3EndTable: a table whose root page is the schema's own page 1 is
                // corrupt (`SQLITE_CORRUPT`, no message).
                return Err(sql_err(""));
            }
            check("table", &def.name, &def.name)?;
            if !start_table(schema, &def.name)? {
                return Ok(());
            }
            let mut t = build_table(&def, false, root).map_err(|e| {
                if exact_build_error(&e) {
                    sql_err(e)
                } else {
                    corrupt(name, e)
                }
            })?;
            // sqlite3EndTable resolves the CHECK constraints, then each generated column
            // (sqlite3ResolveSelfReference while the schema loads).
            if let Some(m) =
                crate::resolve::self_reference(schema, &t, &parser.checks, &parser.gen_exprs)?
            {
                return Err(sql_err(m));
            }
            t.gen_exprs = parser.gen_exprs.clone();
            schema.tables.push(Arc::new(t));
        }
        Stmt::Virtual {
            name: vname,
            db,
            module,
            args,
        } => {
            if db.is_some() {
                return Err(sql_err("corrupt database"));
            }
            check("table", &vname, &vname)?;
            if !start_table(schema, &vname)? {
                return Ok(());
            }
            // A root page on a virtual table's row is ignored (sqlite3VtabFinishParse).
            let t = Table::new(vname, TabKind::Virtual { module, args });
            schema.tables.push(Arc::new(t));
        }
        Stmt::View {
            name: vname,
            db,
            temp,
            cols,
            select,
        } => {
            // TEMP in main's sqlite_schema: the object loads into main (db->init.iDb).
            let _ = temp;
            if db.is_some() {
                return Err(sql_err("corrupt database"));
            }
            check("view", &vname, &vname)?;
            if !start_table(schema, &vname)? {
                return Ok(());
            }
            crate::resolve::check_view_fix(&select)
                .map_err(|e| sql_err(format!("view {vname} {e}")))?;
            // sqlite3EndTable: a view has no root page.
            if root != 0 {
                return Err(sql_err(""));
            }
            let mut t = Table::new(vname, TabKind::View { select, cols });
            t.no_visible_rowid = true;
            schema.tables.push(Arc::new(t));
        }
        Stmt::Index {
            name: iname,
            db,
            table,
            unique,
            items,
            partial,
        } => {
            if db.is_some() {
                return Err(sql_err("corrupt database"));
            }
            let Some(tab) = schema.find_table(&table) else {
                return Err(sql_err(format!("no such table: main.{table}")));
            };
            match tab.kind {
                TabKind::Ordinary => {}
                TabKind::View { .. } | TabKind::Ephemeral => {
                    return Err(sql_err("views may not be indexed"));
                }
                TabKind::Virtual { .. } => {
                    return Err(sql_err("virtual tables may not be indexed"));
                }
            }
            let tab_name = tab.name.clone();
            check("index", &iname, &tab_name)?;
            if schema.find_index(&iname).is_some() {
                return Err(if if_not_exists {
                    sql_err("")
                } else {
                    sql_err(format!("index {iname} already exists"))
                });
            }
            let t = schema
                .find_table_mut(&table)
                .ok_or_else(|| corrupt(name, "no table"))?;
            if let Some(m) = nulls_error(&items) {
                return Err(sql_err(m));
            }
            if items.len() > 2000 {
                return Err(sql_err("too many columns in index"));
            }
            let mut cols = Vec::new();
            let mut colls = Vec::new();
            let mut descs = Vec::new();
            for it in &items {
                descs.push(it.desc);
                let (term, coll) = index_term(&it.expr);
                let term = term.ok_or_else(|| corrupt(name, "bad index term"))?;
                // sqlite3ResolveSelfReference(NC_IdxExpr) on a bare name: a column, or (when
                // written in double quotes) a string literal; rowid is not visible here.
                let j: i32 = match term.op {
                    tk::ID | tk::STRING => match t.col_index(&term.token) {
                        Some(j) => i32::try_from(j).map_err(|e| corrupt(name, e))?,
                        None if term.op == tk::ID && term.has(crate::ast::ep::DBL_QUOTED) => {
                            XN_EXPR
                        }
                        None => {
                            return Err(sql_err(format!("no such column: {}", term.token)));
                        }
                    },
                    tk::DOT => {
                        return Err(sql_err(
                            "the \".\" operator prohibited in index expressions",
                        ));
                    }
                    _ => XN_EXPR,
                };
                cols.push(j);
                let c = coll
                    .or_else(|| {
                        usize::try_from(j)
                            .ok()
                            .and_then(|j| t.cols.get(j))
                            .and_then(|c| c.coll.clone())
                    })
                    .unwrap_or_else(|| "BINARY".into());
                colls.push(c);
            }
            if t.indexes.iter().any(|i| i.tnum == root) {
                return Err(sql_err("invalid rootpage"));
            }
            t.indexes.insert(
                0,
                Index {
                    name: iname,
                    cols,
                    colls,
                    descs,
                    on_error: if unique { oe::ABORT } else { oe::NONE },
                    idx_type: IDX_APPDEF,
                    partial: partial.is_some(),
                    tnum: root,
                },
            );
            reorder_replace(&mut t.indexes);
        }
        Stmt::Trigger {
            name: tname,
            db,
            table,
            table_db,
            instead,
            after,
        } => {
            if db.is_some() {
                return Err(sql_err("corrupt database"));
            }
            // sqlite3BeginTrigger during the load drops the database of the trigger's table
            // (`temp.t`, `aux.t`): the table is looked up in main.
            let _ = table_db;
            let Some(tab) = schema.find_table(&table) else {
                return Err(sql_err(format!("no such table: main.{table}")));
            };
            if matches!(tab.kind, TabKind::Virtual { .. }) {
                return Err(sql_err("cannot create triggers on virtual tables"));
            }
            let is_view = matches!(tab.kind, TabKind::View { .. } | TabKind::Ephemeral);
            let tab_name = tab.name.clone();
            check("trigger", &tname, &tab_name)?;
            if schema.triggers.iter().any(|t| stricmp(&t.name, &tname)) {
                return Err(if if_not_exists {
                    sql_err("")
                } else {
                    sql_err(format!("trigger {raw_name} already exists"))
                });
            }
            if tab_name.len() >= 7
                && tab_name
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("sqlite_"))
            {
                return Err(sql_err("cannot create trigger on system table"));
            }
            if is_view && !instead {
                return Err(sql_err(format!(
                    "cannot create {} trigger on view: {table}",
                    if after { "AFTER" } else { "BEFORE" }
                )));
            }
            if !is_view && instead {
                return Err(sql_err(format!(
                    "cannot create INSTEAD OF trigger on table: {table}"
                )));
            }
            // A root page on a trigger's row is ignored.
            let _ = root;
            schema.triggers.push(Trigger { name: tname });
        }
    }
    Ok(())
}

/// The `sqlite_schema` table itself (`PRAGMA table_xinfo(sqlite_master)`).
pub fn schema_table() -> Table {
    let mut t = Table::new("sqlite_master".into(), TabKind::Ordinary);
    for (n, ty, e, a) in [
        ("type", "text", 6u8, AFF_TEXT),
        ("name", "text", 6, AFF_TEXT),
        ("tbl_name", "text", 6, AFF_TEXT),
        ("rootpage", "int", 3, AFF_INTEGER),
        ("sql", "text", 6, AFF_TEXT),
    ] {
        let _ = ty;
        t.cols.push(Column {
            name: n.into(),
            ectype: e,
            affinity: a,
            ..Default::default()
        });
    }
    t.tnum = 1;
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(sql: &str) -> Result<Table, String> {
        match Parser::new(sql)?.parse_schema_stmt()? {
            Stmt::Table(d) => build_table(&d, false, 2),
            _ => Err("not a table".into()),
        }
    }

    #[test]
    fn autoindexes_and_types() {
        let t = table("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, u TEXT UNIQUE ON CONFLICT REPLACE, v TEXT UNIQUE, w TEXT, UNIQUE (w) ON CONFLICT IGNORE, UNIQUE (v, w))").unwrap_or_else(|e| unreachable!("{e}"));
        let names: Vec<&str> = t.indexes.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "sqlite_autoindex_t_4",
                "sqlite_autoindex_t_3",
                "sqlite_autoindex_t_2",
                "sqlite_autoindex_t_1"
            ]
        );
        assert_eq!(t.ipkey, 0);
        let t = table(
            "CREATE TABLE t (\"a\" \"VARCHAR\"(10), b 'TEXT', c [INT], e INTEGER  UNSIGNED  BIG)",
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        let types: Vec<Option<String>> = t.cols.iter().map(Column::decltype).collect();
        assert_eq!(
            types,
            [
                Some("VARCHAR".into()),
                Some("TEXT".into()),
                Some("INT".into()),
                Some("INTEGER  UNSIGNED  BIG".into())
            ]
        );
    }

    #[test]
    fn without_rowid_and_strict() {
        let t = table("CREATE TABLE t (a, b, PRIMARY KEY (b, a, b)) WITHOUT ROWID")
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(t.pk_index().map(|i| i.cols.clone()), Some(vec![1, 0]));
        assert!(t.cols.iter().all(|c| c.notnull == oe::ABORT));
        assert!(table("CREATE TABLE t (a) STRICT").is_err());
        assert!(table("CREATE TABLE t (a INTEGER, a TEXT)").is_err());
    }
}
