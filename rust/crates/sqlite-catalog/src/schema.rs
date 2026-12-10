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
    fn create_auto_index(
        &mut self,
        list: Option<&[SortItem]>,
        on_error: u8,
        idx_type: u8,
    ) -> BResult {
        let r = self.create_auto_index_inner(list, on_error, idx_type);
        reorder_replace(&mut self.tab.indexes);
        r
    }

    fn create_auto_index_inner(
        &mut self,
        list: Option<&[SortItem]>,
        on_error: u8,
        idx_type: u8,
    ) -> BResult {
        if self.in_vtab_decl && idx_type != IDX_PK {
            return Ok(());
        }
        if list.is_some_and(|l| l.iter().any(|i| i.nulls)) {
            return Err("unsupported use of NULLS".into());
        }
        let n = self.tab.indexes.len() + 1;
        let name = format!("sqlite_autoindex_{}_{}", self.tab.name, n);
        let mut cols = Vec::new();
        let mut colls = Vec::new();
        match list {
            None => {
                let last = self.tab.cols.len().checked_sub(1).ok_or("no column")?;
                if let Some(c) = self.tab.cols.get_mut(last) {
                    c.unique = true;
                }
                cols.push(i32::try_from(last).map_err(|e| e.to_string())?);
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
                            None => {
                                return Err(
                                    "expressions prohibited in PRIMARY KEY and UNIQUE constraints"
                                        .into(),
                                );
                            }
                        },
                        _ => {
                            return Err(
                                "expressions prohibited in PRIMARY KEY and UNIQUE constraints"
                                    .into(),
                            );
                        }
                    };
                    cols.push(i32::try_from(j).map_err(|e| e.to_string())?);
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
            if list.is_some_and(|l| l.iter().any(|i| i.nulls)) {
                return Err("unsupported use of NULLS".into());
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
            self.create_auto_index(list, on_error, IDX_PK)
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
            Action::Default(text) => {
                let c = self.last_col()?;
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
                self.create_auto_index(list.as_deref(), *on_error, IDX_UNIQUE)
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
            self.create_auto_index(Some(std::slice::from_ref(&item)), kc, IDX_PK)?;
        } else if let Some(pk) = self.tab.indexes.iter_mut().find(|i| i.idx_type == IDX_PK) {
            let mut cols: Vec<i32> = Vec::new();
            let mut colls: Vec<String> = Vec::new();
            for (c, cl) in pk.cols.iter().zip(pk.colls.iter()) {
                if !cols
                    .iter()
                    .zip(&colls)
                    .any(|(x, y)| x == c && stricmp(y, cl))
                {
                    cols.push(*c);
                    colls.push(cl.clone());
                }
            }
            pk.cols = cols;
            pk.colls = colls;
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
    /// Views whose SELECT uses a construct this port does not model (name -> reason).
    pub opaque_views: Vec<(String, String)>,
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

    fn name_taken(&self, name: &str) -> bool {
        self.find_table(name).is_some()
    }
}

fn corrupt(name: &str, why: impl std::fmt::Display) -> Error {
    Error::Unsupported(format!("malformed database schema ({name}) - {why}"))
}

fn text(v: &Value) -> Option<&str> {
    match v {
        Value::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

/// `sqlite3GetUInt32` on the text form of the rootpage column.
fn rootpage(v: &Value) -> Option<u32> {
    match v {
        Value::Integer(i) => u32::try_from(*i).ok(),
        Value::Text(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => {
            s.parse::<u64>().ok().and_then(|n| u32::try_from(n).ok())
        }
        _ => None,
    }
}

/// Load the schema from the rows of `sqlite_schema` (rowid order), as `sqlite3InitOne` does.
/// `mx_page` is the database size in pages. Every condition SQLite reports as a malformed
/// schema (or that this port cannot read) is `Unsupported`.
pub fn load(rows: &[MasterRow], mx_page: u32) -> Result<Schema, Error> {
    let mut schema = Schema::default();
    for row in rows {
        let (Some(ty), Some(name), Some(tbl)) =
            (text(&row.typ), text(&row.name), text(&row.tbl_name))
        else {
            return Err(corrupt("?", "type, name or tbl_name is not text"));
        };
        let Some(root) = rootpage(&row.rootpage) else {
            return Err(corrupt(name, "invalid rootpage"));
        };
        let sql = match &row.sql {
            Value::Text(s) => Some(s.as_str()),
            Value::Null => None,
            _ => return Err(corrupt(name, "sql is not text")),
        };
        match sql {
            Some(s)
                if s.len() >= 2
                    && s.as_bytes()
                        .get(..2)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b"cr")) =>
            {
                if s.contains('\0') {
                    return Err(corrupt(name, "NUL in schema SQL"));
                }
                if root > mx_page && mx_page > 0 {
                    return Err(corrupt(name, "invalid rootpage"));
                }
                load_stmt(&mut schema, ty, name, tbl, root, s)?;
            }
            Some(s) if !s.is_empty() => return Err(corrupt(name, "unexpected SQL")),
            _ => {
                // An index created for a PRIMARY KEY or UNIQUE constraint: record its root page.
                let Some(t) = schema
                    .tables
                    .iter_mut()
                    .find(|t| t.indexes.iter().any(|i| stricmp(&i.name, name)))
                else {
                    return Err(corrupt(name, "orphan index"));
                };
                let t = Arc::make_mut(t);
                if root < 2 || root > mx_page || t.indexes.iter().any(|i| i.tnum == root) {
                    return Err(corrupt(name, "invalid rootpage"));
                }
                if let Some(i) = t.indexes.iter_mut().find(|i| stricmp(&i.name, name)) {
                    i.tnum = root;
                }
            }
        }
    }
    Ok(schema)
}

/// Parse errors that mean "valid SQL this port does not model" rather than a syntax error.
fn not_ported(e: &str) -> bool {
    e.contains("not ported")
}

fn load_stmt(
    schema: &mut Schema,
    ty: &str,
    name: &str,
    tbl: &str,
    root: u32,
    sql: &str,
) -> Result<(), Error> {
    let parsed = Parser::new(sql).and_then(|mut p| p.parse_schema_stmt());
    let stmt = match parsed {
        Ok(s) => s,
        Err(e) if not_ported(&e) && stricmp(ty, "view") && stricmp(name, tbl) => {
            // A view whose SELECT uses a construct the parser does not build (e.g. multi-row
            // VALUES): keep it opaque; statements that need its columns answer Unsupported.
            if schema.name_taken(name) {
                return Err(corrupt(name, format!("view {name} already exists")));
            }
            let mut t = Table::new(name.to_string(), TabKind::Ephemeral);
            t.no_visible_rowid = true;
            schema.tables.push(Arc::new(t));
            schema.opaque_views.push((name.to_ascii_lowercase(), e));
            return Ok(());
        }
        Err(e) => return Err(corrupt(name, e)),
    };
    // sqlite3CheckObjectName during init: type, name and tbl_name must match the SQL.
    let check = |want_ty: &str, obj: &str, parent: &str| -> Result<(), Error> {
        if stricmp(want_ty, ty) && stricmp(obj, name) && stricmp(parent, tbl) {
            Ok(())
        } else {
            Err(corrupt(
                name,
                "type, name or tbl_name does not match the SQL",
            ))
        }
    };
    match stmt {
        Stmt::Table(def) => {
            if def.temp || def.db.is_some() {
                return Err(corrupt(name, "corrupt database"));
            }
            check("table", &def.name, &def.name)?;
            if schema.name_taken(&def.name) {
                return Err(corrupt(name, format!("table {} already exists", def.name)));
            }
            let t = build_table(&def, false, root).map_err(|e| corrupt(name, e))?;
            schema.tables.push(Arc::new(t));
        }
        Stmt::Virtual {
            name: vname,
            db,
            module,
            args,
        } => {
            if db.is_some() {
                return Err(corrupt(name, "corrupt database"));
            }
            check("table", &vname, &vname)?;
            if root != 0 {
                return Err(corrupt(name, "invalid rootpage"));
            }
            if schema.name_taken(&vname) {
                return Err(corrupt(name, format!("table {vname} already exists")));
            }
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
            if temp || db.is_some() {
                return Err(corrupt(name, "corrupt database"));
            }
            check("view", &vname, &vname)?;
            if root != 0 {
                return Err(corrupt(name, "invalid rootpage"));
            }
            if schema.name_taken(&vname) {
                return Err(corrupt(name, format!("view {vname} already exists")));
            }
            crate::resolve::check_view_fix(&select)
                .map_err(|e| corrupt(name, format!("view {vname} {e}")))?;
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
                return Err(corrupt(name, "corrupt database"));
            }
            let Some(tab) = schema.find_table(&table) else {
                return Err(corrupt(name, format!("no such table: main.{table}")));
            };
            let tab_name = tab.name.clone();
            check("index", &iname, &tab_name)?;
            if schema.find_index(&iname).is_some() {
                return Err(corrupt(name, format!("index {iname} already exists")));
            }
            let t = schema
                .find_table_mut(&table)
                .ok_or_else(|| corrupt(name, "no table"))?;
            match t.kind {
                TabKind::Ordinary => {}
                TabKind::View { .. } | TabKind::Ephemeral => {
                    return Err(corrupt(name, "views may not be indexed"));
                }
                TabKind::Virtual { .. } => {
                    return Err(corrupt(name, "virtual tables may not be indexed"));
                }
            }
            if items.iter().any(|i| i.nulls) {
                return Err(corrupt(name, "unsupported use of NULLS"));
            }
            if items.len() > 2000 {
                return Err(corrupt(name, "too many columns in index"));
            }
            let mut cols = Vec::new();
            let mut colls = Vec::new();
            for it in &items {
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
                            return Err(corrupt(name, format!("no such column: {}", term.token)));
                        }
                    },
                    tk::DOT => {
                        return Err(corrupt(
                            name,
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
            if t.indexes.iter().any(|i| i.tnum == root && root != 0) {
                return Err(corrupt(name, "invalid rootpage"));
            }
            t.indexes.insert(
                0,
                Index {
                    name: iname,
                    cols,
                    colls,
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
        } => {
            if db.is_some() {
                return Err(corrupt(name, "corrupt database"));
            }
            if table_db.as_deref().is_some_and(|d| !stricmp(d, "main")) {
                return Err(corrupt(name, "trigger on another database"));
            }
            let Some(tab) = schema.find_table(&table) else {
                return Err(corrupt(name, format!("no such table: main.{table}")));
            };
            if tab.name.len() >= 7
                && tab
                    .name
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("sqlite_"))
            {
                return Err(corrupt(name, "cannot create trigger on system table"));
            }
            if matches!(tab.kind, TabKind::Virtual { .. }) {
                return Err(corrupt(name, "cannot create triggers on virtual tables"));
            }
            let tab_name = tab.name.clone();
            check("trigger", &tname, &tab_name)?;
            if schema.triggers.iter().any(|t| stricmp(&t.name, &tname)) {
                return Err(corrupt(name, format!("trigger {tname} already exists")));
            }
            if root != 0 {
                return Err(corrupt(name, "invalid rootpage"));
            }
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
