//! View columns as SQLite 3.54.1 computes them for `PRAGMA table_xinfo(view)`:
//! `sqlite3ViewGetColumnNames` -> `sqlite3ResultSetOfSelect` -> `sqlite3SelectPrep`
//! (`selectExpander`, `sqlite3ProcessJoin`, `resolveSelectStep` / `resolveExprStep` /
//! `lookupName`, `selectAddSubqueryTypeInfo`), then `sqlite3ColumnsFromExprList` and
//! `sqlite3SubqueryColumnTypes` (`columnType`, `sqlite3ExprAffinity`, `sqlite3ExprDataType`).
//!
//! The port keeps SQLite's walk order and error bookkeeping (`sqlite3ErrorMsg` replaces the
//! message and later steps may record another one), so that the reported error is SQLite's.
//! Covered as well: eponymous table-valued functions (`pragma_*` with the column schemas of
//! `pragmaVtabConnect`, `json_each`/`json_tree`/`jsonb_*`, `fts3tokenize`, `fts4aux`),
//! parenthesized joins kept as nested FROM terms (SF_NestedFrom: the `*` expansion with
//! "DATABASE.TABLE.COLUMN" names, `sqlite3MatchEName`, USING terms and rowids), multi-row
//! VALUES and row-value IN lists (UNION ALL chains of VALUES, as the parser builds them
//! while a schema loads), compound ORDER BY terms that are expressions
//! (`resolveOrderByTermToExprList` with `sqlite3ExprCompare`), `VIEWs and/or subqueries nested
//! too deep` (`pParse->nNestSel`). The sixth and later result columns of one name get a
//! random suffix in SQLite (`sqlite3_randomness`); with deterministic suffixes (the default,
//! ADR-017) the counter goes on instead, advanced past every name of the result; with them off
//! those names answer `Error::Internal` (the exact model of SQLite for the differential tests).

use std::collections::HashMap;

use crate::Error;
use crate::ast::{
    ColRef, ENAME_NAME, ENAME_ROWID, ENAME_TAB, Expr, Item, Select, SortItem, SrcItem, Window, ep,
    jt, sf,
};
use crate::functions::{self, DIRECT_ONLY};
use crate::schema::{
    AFF_BLOB, AFF_FLEXNUM, AFF_INTEGER, AFF_NONE, AFF_NUMERIC, AFF_TEXT, Column, STD_AFF, STD_TYPE,
    Schema, TabKind, Table, affinity_type, is_rowid, stricmp,
};
use crate::token::tk;

/// `SQLITE_AFF_DEFER`: the affinity of the coalesce() of a FULL JOIN ... USING column is
/// that of its first argument.
const AFF_DEFER: u8 = 0x58;

type VtabCols = HashMap<String, crate::Result<Vec<Column>>>;

/// Bound on the resolver's recursion (views, selects and expressions together). SQLite's own
/// limits, reproduced here (expression height 1000 across nested subqueries and views,
/// `Expression tree is too large`; VIEW/subquery nesting 1000, `VIEWs and/or subqueries nested
/// too deep`; parser stack, `Recursion limit`), stop every statement long before it: reaching
/// it is an internal error.
const MAX_RECURSION: u32 = 60_000;

/// `SQLITE_DETERMINISTIC` (`SQLITE_FUNC_CONSTANT`) in the function list's flags.
const SQLITE_DETERMINISTIC: u32 = 0x800;

/// `sqlite3ResolveSelfReference` while the schema loads (`db->init.busy`): resolve the CHECK
/// constraints (`checks`, one expression list: the first expression with an error stops it)
/// or the generated column expressions (`gens`, each resolved; the last error message wins) of
/// `table`, as `sqlite3EndTable` does. The error message SQLite leaves, if any.
pub fn self_reference(
    schema: &Schema,
    table: &Table,
    checks: &[Expr],
    gens: &[Expr],
) -> Result<Option<String>, Error> {
    let vtabs = VtabCols::new();
    let mut cx = Ctx {
        schema,
        vtabs: &vtabs,
        arena: Vec::new(),
        schema_ids: HashMap::new(),
        views: HashMap::new(),
        busy: Vec::new(),
        next_cursor: 0,
        n_err: 0,
        msg: None,
        suppress: 0,
        with: Vec::new(),
        depth: 0,
        random_draws: 0,
        deterministic_suffixes: true,
        n_nest_sel: 0,
        cursor_base: 0,
        init_busy: true,
        n_height: 0,
        inline_heights: HashMap::new(),
    };
    let tid = cx.new_tab(table.clone());
    let nc = |flags: u32| Nc {
        srcs: vec![NcSrc {
            cursor: -1,
            tab: tid,
            alias: None,
            using: None,
            jointype: 0,
            schema_table: false,
            is_subquery: false,
            nested: None,
        }],
        flags,
        ..Default::default()
    };
    let mut any = false;
    let mut ncs = vec![nc(NC_IS_CHECK)];
    for e in checks {
        let mut e = e.clone();
        if cx.resolve_expr_names(&mut ncs, &mut e)? {
            any = true;
            break;
        }
    }
    for e in gens {
        let mut e = e.clone();
        let mut ncs = vec![nc(NC_GEN_COL)];
        cx.n_err = 0;
        if cx.resolve_expr_names(&mut ncs, &mut e)? {
            any = true;
        }
    }
    Ok(if any {
        Some(cx.msg.unwrap_or_default())
    } else {
        None
    })
}

/// Walker return codes.
const CONTINUE: u8 = 0;
const PRUNE: u8 = 1;
const ABORT: u8 = 2;

/// NameContext flags.
const NC_ALLOW_AGG: u32 = 0x0001;
/// `NC_IsCheck`: a CHECK constraint (sqlite3ResolveSelfReference).
const NC_IS_CHECK: u32 = 0x0004;
/// `NC_GenCol`: a generated column's expression.
const NC_GEN_COL: u32 = 0x0008;
const NC_HAS_AGG: u32 = 0x0010;
const NC_UE_LIST: u32 = 0x0080;
const NC_ALLOW_WIN: u32 = 0x4000;
const NC_HAS_WIN: u32 = 0x8000;
const NC_WHERE: u32 = 0x0010_0000;
const NC_NO_SELECT: u32 = 0x0008_0000;

/// `sqlite3RowidAlias`: the first of `_ROWID_`, `ROWID`, `OID` that no column is named.
fn rowid_alias(t: &Table) -> Option<&'static str> {
    ["_ROWID_", "ROWID", "OID"]
        .into_iter()
        .find(|a| !t.cols.iter().any(|c| stricmp(&c.name, a)))
}

/// `sqlite3MatchEName`: whether a result-set item of a nested FROM ("DATABASE.TABLE.COLUMN"
/// or "DATABASE.TABLE.<rowid alias>") matches `db`, `tab` and `col` (`None` matches
/// anything). `rowid` is set for a rowid entry that matches; without it such entries never
/// match.
fn match_ename(
    item: &Item,
    col: Option<&str>,
    tab: Option<&str>,
    db: Option<&str>,
    rowid: Option<&mut bool>,
) -> bool {
    let kind = item.ename_kind;
    if kind != ENAME_TAB && (kind != ENAME_ROWID || rowid.is_none()) {
        return false;
    }
    let span = item.ename.as_deref().unwrap_or("");
    let (span_db, rest) = span.split_once('.').unwrap_or((span, ""));
    if let Some(d) = db
        && !stricmp(span_db, d)
    {
        return false;
    }
    let (span_tab, span_col) = rest.split_once('.').unwrap_or((rest, ""));
    if let Some(t) = tab
        && !stricmp(span_tab, t)
    {
        return false;
    }
    if let Some(c) = col {
        if kind == ENAME_TAB && !stricmp(span_col, c) {
            return false;
        }
        if kind == ENAME_ROWID && !is_rowid(c) {
            return false;
        }
    }
    if kind == ENAME_ROWID
        && let Some(r) = rowid
    {
        *r = true;
    }
    true
}

/// A broken invariant of the resolver (the parser never builds such an expression).
fn internal<T>(why: impl Into<String>) -> Result<T, Error> {
    Err(Error::Internal(why.into()))
}

/// `sqlite3FixSelect` for a view in the main schema: a FROM term may only name the main
/// database (variables were already rejected by the parser).
pub fn check_view_fix(sel: &Select) -> Result<(), String> {
    fn fix_select(s: &Select) -> Result<(), String> {
        let mut cur = Some(s);
        while let Some(p) = cur {
            for it in &p.src {
                if it.subquery.is_none()
                    && let Some(db) = &it.db
                    && !stricmp(db, "main")
                {
                    return Err(format!("cannot reference objects in database {db}"));
                }
                if let Some(sq) = &it.subquery {
                    fix_select(sq)?;
                }
                if let Some(on) = &it.on {
                    fix_expr(on)?;
                }
                for a in it.func_args.iter().flatten() {
                    fix_expr(a)?;
                }
            }
            for it in &p.elist {
                fix_expr(&it.expr)?;
            }
            for e in [&p.where_, &p.having, &p.limit, &p.offset]
                .into_iter()
                .flatten()
            {
                fix_expr(e)?;
            }
            for it in p.group_by.iter().flatten() {
                fix_expr(&it.expr)?;
            }
            for it in p.order_by.iter().flatten() {
                fix_expr(&it.expr)?;
            }
            for c in p.with.iter().flatten() {
                fix_select(&c.select)?;
            }
            cur = p.prior.as_deref();
        }
        Ok(())
    }
    fn fix_expr(e: &Expr) -> Result<(), String> {
        if let Some(s) = &e.select {
            fix_select(s)?;
        }
        for x in [&e.left, &e.right].into_iter().flatten() {
            fix_expr(x)?;
        }
        for x in e.list.iter().flatten() {
            fix_expr(x)?;
        }
        Ok(())
    }
    fix_select(sel)
}

/// A FROM term as a name context sees it.
#[derive(Debug, Clone)]
struct NcSrc {
    cursor: i32,
    tab: usize,
    alias: Option<String>,
    using: Option<Vec<String>>,
    jointype: u8,
    /// `pTab->tnum == 1`: the schema table (`isValidSchemaTableName`).
    schema_table: bool,
    is_subquery: bool,
    /// The expanded result set of a parenthesized join kept as a nested FROM term.
    nested: Option<Vec<Item>>,
}

/// SQLite's `NameContext` (one entry of the chain; the chain is a stack, innermost last).
#[derive(Debug, Clone, Default)]
struct Nc {
    srcs: Vec<NcSrc>,
    flags: u32,
    /// `uNC.pEList` for result-set alias lookups.
    elist: Option<Vec<Item>>,
    /// `pWinSelect->pWinDefn`.
    win_defs: Vec<Window>,
    n_err: u32,
}

/// A WITH clause on the `pParse->pWith` stack.
#[derive(Debug, Clone)]
struct WithFrame {
    ctes: Vec<crate::ast::Cte>,
    /// `bView`: CTE lookups do not search past this frame.
    view: bool,
    /// `zCteErr` per CTE while it is being expanded.
    cte_err: Vec<Option<&'static str>>,
}

/// What one connection remembers between statements: the tables name resolution created and
/// the views whose columns were computed (SQLite keeps a view's columns in its `Table` once
/// computed, even when only the collation check of the result failed).
#[derive(Debug, Default)]
pub struct ViewCache {
    /// Tables (schema tables, views, subqueries, CTEs).
    arena: Vec<Table>,
    schema_ids: HashMap<String, usize>,
    /// Computed views: (table id, resolved SELECT).
    views: HashMap<String, (usize, Select)>,
    next_cursor: i32,
    /// Random column-name suffixes drawn so far (see [`RANDOM_SUFFIX_BASE`]).
    random_draws: u64,
    /// Replace SQLite's random suffix by a deterministic one (see
    /// [`crate::Database::set_deterministic_suffixes`]).
    pub deterministic_suffixes: bool,
}

impl ViewCache {
    /// An empty cache; `deterministic_suffixes` as [`crate::Database::set_deterministic_suffixes`].
    pub fn new(deterministic_suffixes: bool) -> ViewCache {
        ViewCache {
            deterministic_suffixes,
            ..ViewCache::default()
        }
    }
}

/// `sqlite3ColumnsFromExprList` gives the sixth and later result columns of one name a suffix
/// from `sqlite3_randomness` (a ChaCha20 stream seeded once per process from `/dev/urandom`):
/// it differs between runs of the same program. Each draw is represented here by a number
/// SQLite can never print (`%u` of a u32 has at most 10 digits), starting at this base, so
/// that the names still collide, strip (`:digits`) and propagate exactly as SQLite's do; a
/// view whose own columns still carry one answers `Error::Internal` (unless deterministic suffixes
/// were asked for).
const RANDOM_SUFFIX_BASE: u64 = 90_000_000_000;

/// Whether `name` ends with a suffix drawn in place of SQLite's random one.
fn has_random_suffix(name: &str) -> bool {
    name.split(':').skip(1).any(|d| {
        d.len() == 11
            && d.bytes().all(|c| c.is_ascii_digit())
            && d.parse::<u64>().is_ok_and(|v| v >= RANDOM_SUFFIX_BASE)
    })
}

/// The length of `name` without a trailing `:digits` (`sqlite3ColumnsFromExprList`: the
/// digits after the last `:` are dropped before a new suffix is added).
fn suffix_base_len(name: &str) -> usize {
    let b = name.as_bytes();
    let mut n = b.len();
    if n > 0 {
        let mut j = n - 1;
        while j > 0 && b.get(j).is_some_and(u8::is_ascii_digit) {
            j -= 1;
        }
        if b.get(j) == Some(&b':') {
            n = j;
        }
    }
    n
}

pub struct Ctx<'a> {
    schema: &'a Schema,
    vtabs: &'a VtabCols,
    arena: Vec<Table>,
    schema_ids: HashMap<String, usize>,
    views: HashMap<String, (usize, Select)>,
    busy: Vec<String>,
    next_cursor: i32,
    n_err: u32,
    msg: Option<String>,
    suppress: u32,
    with: Vec<WithFrame>,
    depth: u32,
    random_draws: u64,
    deterministic_suffixes: bool,
    /// `pParse->nNestSel`.
    n_nest_sel: u32,
    /// The first cursor of this statement.
    cursor_base: i32,
    /// `db->init.busy`: the schema is being loaded (unknown functions are tolerated).
    init_busy: bool,
    /// `pParse->nHeight`.
    n_height: u32,
    /// [`Ctx::view_inline_height`] per view (lower-case name).
    inline_heights: HashMap<String, u32>,
}

/// The column names and declared types of a view (or the error SQLite reports), using and
/// updating the connection's `cache`.
pub fn view_columns(
    schema: &Schema,
    vtabs: &VtabCols,
    cache: &mut ViewCache,
    view: &Table,
) -> Result<Vec<(String, Option<String>)>, Error> {
    let mut cx = Ctx {
        schema,
        vtabs,
        arena: std::mem::take(&mut cache.arena),
        schema_ids: std::mem::take(&mut cache.schema_ids),
        views: std::mem::take(&mut cache.views),
        busy: Vec::new(),
        next_cursor: cache.next_cursor,
        n_err: 0,
        msg: None,
        suppress: 0,
        with: Vec::new(),
        depth: 0,
        random_draws: cache.random_draws,
        deterministic_suffixes: cache.deterministic_suffixes,
        n_nest_sel: 0,
        cursor_base: cache.next_cursor,
        init_busy: false,
        n_height: 0,
        inline_heights: HashMap::new(),
    };
    let id = cx.view_table(view);
    // Keep what this statement computed; tables it allocated but did not cache are dropped
    // only when nothing refers to them (an arena never shrinks below a cached id).
    cache.arena = std::mem::take(&mut cx.arena);
    cache.schema_ids = std::mem::take(&mut cx.schema_ids);
    cache.views = std::mem::take(&mut cx.views);
    cache.next_cursor = cx.next_cursor;
    cache.random_draws = cx.random_draws;
    match id? {
        Some(id) => {
            let cols: Vec<(String, Option<String>)> = cache
                .arena
                .get(id)
                .map(|t| {
                    t.cols
                        .iter()
                        .map(|c| (c.name.clone(), c.decltype()))
                        .collect()
                })
                .unwrap_or_default();
            if cols.iter().any(|(n, _)| has_random_suffix(n)) {
                // Only with deterministic suffixes switched off, the model of SQLite's random
                // draw used by the differential tests against C SQLite; the driver never
                // switches them off (ADR-017).
                return Err(Error::Internal(
                    "a column name with SQLite's random suffix (more than five result columns of one name; deterministic suffixes off)"
                        .into(),
                ));
            }
            Ok(cols)
        }
        None => Err(Error::Sqlite(cx.msg.unwrap_or_default())),
    }
}

/// A view resolved as `SELECT * FROM view` resolves it, for evaluation: the table arena the
/// resolved tree refers to, the view's resolved SELECT and its column names. A prepare error
/// is `Error::Sqlite` with SQLite's message.
pub(crate) fn resolve_view(
    schema: &Schema,
    vtabs: &VtabCols,
    view: &Table,
) -> Result<(Vec<Table>, Select, Vec<String>), Error> {
    let mut cache = ViewCache::new(true);
    view_columns(schema, vtabs, &mut cache, view)?;
    let key = view.name.to_ascii_lowercase();
    let Some((id, sel)) = cache.views.remove(&key) else {
        return internal("view not computed");
    };
    let names = cache
        .arena
        .get(id)
        .map(|t| t.cols.iter().map(|c| c.name.clone()).collect())
        .unwrap_or_default();
    Ok((cache.arena, sel, names))
}

/// `%r`: 1st, 2nd, 3rd, 4th, ..., 11th, 12th, 13th, 21st.
fn ordinal(n: usize) -> String {
    let x = n % 10;
    let suffix = if x >= 4 || x == 0 || (n / 10) % 10 == 1 {
        "th"
    } else {
        ["", "st", "nd", "rd"].get(x).copied().unwrap_or("th")
    };
    format!("{n}{suffix}")
}

/// `sqlite3IsTrueOrFalse`.
fn is_true_or_false(z: &str) -> bool {
    stricmp(z, "true") || stricmp(z, "false")
}

/// `sqlite3ExprSkipCollateAndLikely`.
fn skip_collate_and_likely(mut e: &Expr) -> &Expr {
    loop {
        if e.op == tk::COLLATE_E {
            match &e.left {
                Some(l) => e = l,
                None => return e,
            }
        } else if e.has(ep::UNLIKELY) {
            match e.list.as_ref().and_then(|l| l.first()) {
                Some(a) => e = a,
                None => return e,
            }
        } else {
            return e;
        }
    }
}

/// `sqlite3ExprIsInteger` (literals only).
fn expr_is_integer(e: &Expr) -> Option<i32> {
    if e.has(ep::INT_VALUE) {
        return Some(e.ival);
    }
    match e.op {
        tk::UPLUS => e.left.as_deref().and_then(expr_is_integer),
        tk::UMINUS => e
            .left
            .as_deref()
            .and_then(expr_is_integer)
            .map(|v| v.wrapping_neg()),
        _ => None,
    }
}

/// `sqlite3ExprVectorSize`.
fn vector_size(e: Option<&Expr>) -> usize {
    match e {
        Some(e) if e.op == tk::VECTOR => e.list.as_ref().map(Vec::len).unwrap_or(0),
        Some(e) if e.op == tk::SELECT_E => e.select.as_ref().map(|s| s.elist.len()).unwrap_or(0),
        _ => 1,
    }
}

impl Ctx<'_> {
    fn error(&mut self, msg: impl Into<String>) {
        if self.suppress == 0 {
            self.n_err += 1;
            self.msg = Some(msg.into());
        }
    }

    fn tab(&self, id: usize) -> Option<&Table> {
        self.arena.get(id)
    }

    fn new_tab(&mut self, t: Table) -> usize {
        self.arena.push(t);
        self.arena.len() - 1
    }

    fn cursor(&mut self) -> i32 {
        self.next_cursor += 1;
        self.next_cursor
    }

    // ------------------------------------------------------------------ views

    /// `sqlite3ViewGetColumnNames` for a view: the arena id of its column table, or None after
    /// recording the error.
    fn view_table(&mut self, view: &Table) -> Result<Option<usize>, Error> {
        let key = view.name.to_ascii_lowercase();
        if let Some((id, _)) = self.views.get(&key) {
            return Ok(Some(*id));
        }
        let TabKind::View { select, cols } = &view.kind else {
            return internal(format!("{} is not a view", view.name));
        };
        if self.busy.iter().any(|b| b == &key) {
            self.error(format!("view {} is circularly defined", view.name));
            return Ok(None);
        }
        self.depth += 1;
        if self.depth > MAX_RECURSION {
            return internal(
                "nesting beyond SQLite's limits (VIEW/subquery nesting and expression height are capped at 1000 before this)",
            );
        }
        self.busy.push(key.clone());
        let saved_with = std::mem::take(&mut self.with);
        let mut sel: Select = (**select).clone();
        let r = self.result_set_of_select(&mut sel, AFF_NONE);
        self.with = saved_with;
        self.busy.pop();
        self.depth -= 1;
        let Some(id) = r? else {
            return Ok(None);
        };
        // The view's columns are kept even when the result's collation check failed (the
        // statement still fails with that error).
        if let Some(names) = cols {
            // CREATE VIEW v(a, b) AS ...: names from the list; types only if the counts agree.
            // After an error (e.g. the collation check of the result) sqlite3ColumnsFromExprList
            // makes no column, so the view is computed again by the next statement.
            if self.n_err > 0 {
                return Ok(None);
            }
            let items: Vec<Item> = names
                .iter()
                .map(|n| Item {
                    expr: Expr::new(tk::ID, n.clone()),
                    ename: Some(n.clone()),
                    ename_kind: ENAME_NAME,
                    ..Default::default()
                })
                .collect();
            let cols = self.columns_from_expr_list(&items)?;
            let mut t = Table::new(view.name.clone(), TabKind::Ephemeral);
            t.cols = cols;
            t.no_visible_rowid = true;
            let nid = self.new_tab(t);
            if self.n_err == 0 && items.len() == sel.elist.len() {
                self.subquery_column_types(nid, &sel, AFF_NONE)?;
            }
            self.views.insert(key, (nid, sel));
            return Ok(if self.n_err > 0 { None } else { Some(nid) });
        }
        if let Some(t) = self.arena.get_mut(id) {
            t.name = view.name.clone();
        }
        self.views.insert(key, (id, sel));
        Ok(if self.n_err > 0 { None } else { Some(id) })
    }

    /// `sqlite3ResultSetOfSelect`.
    fn result_set_of_select(&mut self, sel: &mut Select, aff: u8) -> Result<Option<usize>, Error> {
        // pParse->nNestSel / checkSubqueryNestingDepth (not decremented on an error).
        self.n_nest_sel += 1;
        if self.n_nest_sel >= 1000 {
            self.error("VIEWs and/or subqueries nested too deep");
            return Ok(None);
        }
        let mut ncs: Vec<Nc> = Vec::new();
        self.select_prep(sel, &mut ncs)?;
        if self.n_err > 0 {
            return Ok(None);
        }
        self.n_nest_sel -= 1;
        let left = leftmost(sel);
        let cols = self.columns_from_expr_list(&left.elist)?;
        let mut t = Table::new(String::new(), TabKind::Ephemeral);
        t.cols = cols;
        t.no_visible_rowid = true;
        let id = self.new_tab(t);
        // Errors of the collation check here leave the table usable (the caller keeps it).
        self.subquery_column_types(id, sel, aff)?;
        Ok(Some(id))
    }

    /// `sqlite3SelectPrep`.
    fn select_prep(&mut self, sel: &mut Select, outer: &mut Vec<Nc>) -> Result<(), Error> {
        if sel.flags & sf::HAS_TYPE_INFO != 0 {
            return Ok(());
        }
        self.depth += 1;
        if self.depth > MAX_RECURSION {
            return internal(
                "nesting beyond SQLite's limits (VIEW/subquery nesting and expression height are capped at 1000 before this)",
            );
        }
        let r = self.select_prep_inner(sel, outer);
        self.depth -= 1;
        r
    }

    fn select_prep_inner(&mut self, sel: &mut Select, outer: &mut Vec<Nc>) -> Result<(), Error> {
        if self.expand(sel)? == ABORT || self.n_err > 0 {
            return Ok(());
        }
        self.resolve_select(sel, outer)?;
        if self.n_err > 0 {
            return Ok(());
        }
        self.add_type_info(sel)
    }

    // ------------------------------------------------------------------ expansion

    /// `sqlite3WalkSelect` with `selectExpander` / `sqlite3SelectPopWith` (expressions are
    /// walked too, so subqueries in expressions are expanded while the WITH clauses of the
    /// enclosing SELECT are visible): the compound chain from the rightmost SELECT to the
    /// leftmost.
    fn expand(&mut self, sel: &mut Select) -> Result<u8, Error> {
        let mut cur: Option<&mut Select> = Some(sel);
        let mut pushed = false;
        let mut first = true;
        while let Some(p) = cur {
            let rc = self.select_expander(p, first)?;
            if rc == PRUNE {
                return Ok(CONTINUE);
            }
            if rc == ABORT {
                return Ok(ABORT);
            }
            if first {
                pushed = p.with.is_some();
            }
            first = false;
            // sqlite3WalkSelectExpr
            for it in p.elist.iter_mut() {
                if self.expand_expr(&mut it.expr)? == ABORT {
                    return Ok(ABORT);
                }
            }
            if let Some(w) = p.where_.as_mut()
                && self.expand_expr(w)? == ABORT
            {
                return Ok(ABORT);
            }
            for it in p.group_by.iter_mut().flatten() {
                if self.expand_expr(&mut it.expr)? == ABORT {
                    return Ok(ABORT);
                }
            }
            if let Some(h) = p.having.as_mut()
                && self.expand_expr(h)? == ABORT
            {
                return Ok(ABORT);
            }
            for it in p.order_by.iter_mut().flatten() {
                if self.expand_expr(&mut it.expr)? == ABORT {
                    return Ok(ABORT);
                }
            }
            for e in [p.limit.as_mut(), p.offset.as_mut()].into_iter().flatten() {
                if self.expand_expr(e)? == ABORT {
                    return Ok(ABORT);
                }
            }
            for w in p.win_defn.iter_mut() {
                if self.expand_window(w)? == ABORT {
                    return Ok(ABORT);
                }
            }
            // sqlite3WalkSelectFrom: table-valued function arguments
            for it in p.src.iter_mut() {
                for a in it.func_args.iter_mut().flatten() {
                    if self.expand_expr(a)? == ABORT {
                        return Ok(ABORT);
                    }
                }
            }
            if p.prior.is_none() && pushed {
                self.with.pop();
            }
            cur = p.prior.as_deref_mut();
        }
        Ok(CONTINUE)
    }

    /// `walkExpr` with `sqlite3ExprWalkNoop` during expansion: expand every subquery.
    fn expand_expr(&mut self, e: &mut Expr) -> Result<u8, Error> {
        self.depth += 1;
        if self.depth > MAX_RECURSION {
            return internal(
                "nesting beyond SQLite's limits (VIEW/subquery nesting and expression height are capped at 1000 before this)",
            );
        }
        let r = self.expand_expr_inner(e);
        self.depth -= 1;
        r
    }

    fn expand_expr_inner(&mut self, e: &mut Expr) -> Result<u8, Error> {
        if let Some(ob) = e.agg_order.as_mut() {
            for x in ob.iter_mut() {
                if self.expand_expr(&mut x.expr)? == ABORT {
                    return Ok(ABORT);
                }
            }
        }
        if let Some(l) = e.left.as_deref_mut()
            && self.expand_expr(l)? == ABORT
        {
            return Ok(ABORT);
        }
        if let Some(r) = e.right.as_deref_mut()
            && self.expand_expr(r)? == ABORT
        {
            return Ok(ABORT);
        }
        if let Some(s) = e.select.as_deref_mut()
            && self.expand(s)? == ABORT
        {
            return Ok(ABORT);
        }
        for x in e.list.iter_mut().flatten() {
            if self.expand_expr(x)? == ABORT {
                return Ok(ABORT);
            }
        }
        if let Some(w) = e.win.as_deref_mut() {
            return self.expand_window(w);
        }
        Ok(CONTINUE)
    }

    fn expand_window(&mut self, w: &mut Window) -> Result<u8, Error> {
        for x in w.order_by.iter_mut().flatten() {
            if self.expand_expr(&mut x.expr)? == ABORT {
                return Ok(ABORT);
            }
        }
        for x in w.partition.iter_mut().flatten() {
            if self.expand_expr(x)? == ABORT {
                return Ok(ABORT);
            }
        }
        for x in [
            w.filter.as_deref_mut(),
            w.start.as_deref_mut(),
            w.end.as_deref_mut(),
        ]
        .into_iter()
        .flatten()
        {
            if self.expand_expr(x)? == ABORT {
                return Ok(ABORT);
            }
        }
        Ok(CONTINUE)
    }

    /// `selectExpander` for one SELECT of a compound.
    fn select_expander(&mut self, p: &mut Select, rightmost: bool) -> Result<u8, Error> {
        if p.flags & sf::EXPANDED != 0 {
            return Ok(PRUNE);
        }
        p.flags |= sf::EXPANDED;
        if rightmost && let Some(ctes) = &p.with {
            let n = ctes.len();
            self.with.push(WithFrame {
                ctes: ctes.clone(),
                view: false,
                cte_err: vec![None; n],
            });
        }
        // Look up every FROM term.
        for i in 0..p.src.len() {
            let Some(it) = p.src.get_mut(i) else { break };
            if it.tab.is_some() {
                continue;
            }
            if let Some(sub) = it.subquery.as_deref_mut() {
                if self.expand(sub)? == ABORT {
                    return Ok(ABORT);
                }
                self.expand_subquery(it)?;
                if self.n_err > 0 {
                    return Ok(ABORT);
                }
            } else {
                match self.resolve_from_term_to_cte(it)? {
                    2 => return Ok(ABORT),
                    1 => {}
                    _ => {
                        if self.locate_table_item(it)? == ABORT {
                            return Ok(ABORT);
                        }
                    }
                }
            }
            // INDEXED BY
            if let Some(ib) = it.indexed_by.clone()
                && !it.is_cte
            {
                let found = it
                    .tab
                    .and_then(|id| self.tab(id))
                    .is_some_and(|t| t.indexes.iter().any(|x| stricmp(&x.name, &ib)));
                if !found {
                    self.error(format!("no such index: {ib}"));
                    return Ok(ABORT);
                }
            }
        }
        if self.n_err > 0 || self.process_join(p)? {
            return Ok(ABORT);
        }
        // Errors of the `*` expansion do not stop the walk (later errors may replace them).
        self.expand_stars(p)?;
        if p.elist.len() > 2000 {
            self.error("too many columns in result set");
            return Ok(ABORT);
        }
        Ok(CONTINUE)
    }

    /// `sqlite3ExpandSubquery`.
    fn expand_subquery(&mut self, it: &mut SrcItem) -> Result<(), Error> {
        let Some(sub) = it.subquery.as_deref() else {
            return internal("a subquery FROM term without its SELECT");
        };
        let cols = self.columns_from_expr_list(&leftmost(sub).elist)?;
        it.cursor = self.cursor();
        let name = match &it.alias {
            Some(a) => a.clone(),
            // "%!S" of a parenthesized join.
            None if it.nested_from => format!("(join-{})", sub.sel_id),
            None => format!("\u{0}subquery-{}", it.cursor),
        };
        let mut t = Table::new(name, TabKind::Ephemeral);
        t.cols = cols;
        t.no_visible_rowid = true;
        it.tab = Some(self.new_tab(t));
        Ok(())
    }

    /// `sqlite3LocateTableItem` for a FROM term fixed to the main schema, then the view /
    /// virtual table handling of `selectExpander`.
    fn locate_table_item(&mut self, it: &mut SrcItem) -> Result<u8, Error> {
        let Some(name) = it.name.clone() else {
            return internal("a FROM term without a name");
        };
        it.cursor = self.cursor();
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "sqlite_master" | "sqlite_schema") {
            if it.func_args.is_some() {
                self.error(format!("'{name}' is not a function"));
                return Ok(ABORT);
            }
            let id = self.schema_tab_id("\u{0}sqlite_master", crate::schema::schema_table);
            it.tab = Some(id);
            return Ok(CONTINUE);
        }
        let Some(t) = self.schema.find_table(&name) else {
            match crate::vtab::eponymous(&name) {
                Some(Ok(cols)) => {
                    let id = self.schema_tab_id(&format!("\u{0}eponymous {lower}"), || {
                        let mut t = Table::new(name.clone(), TabKind::Ordinary);
                        t.cols = cols;
                        t
                    });
                    it.tab = Some(id);
                    return Ok(CONTINUE);
                }
                Some(Err(Error::Sqlite(m))) => {
                    self.error(m);
                    return Ok(ABORT);
                }
                Some(Err(e)) => return Err(e),
                None => {}
            }
            self.error(format!("no such table: main.{name}"));
            return Ok(ABORT);
        };
        let t = t.clone();
        match &t.kind {
            TabKind::Ordinary => {
                if it.func_args.is_some() {
                    self.error(format!("'{name}' is not a function"));
                    return Ok(ABORT);
                }
                let id = self.schema_tab_id(&t.name.to_ascii_lowercase(), || (*t).clone());
                it.tab = Some(id);
            }
            TabKind::Virtual { .. } => {
                let cols = match self.vtabs.get(&t.name.to_ascii_lowercase()) {
                    Some(Ok(c)) => c.clone(),
                    Some(Err(Error::Sqlite(m))) => {
                        self.error(m.clone());
                        return Ok(ABORT);
                    }
                    Some(Err(e)) => return Err(e.clone()),
                    None => return internal("virtual table not connected"),
                };
                let key = t.name.to_ascii_lowercase();
                let id = self.schema_tab_id(&key, || {
                    let mut v = (*t).clone();
                    v.cols = cols;
                    v
                });
                it.tab = Some(id);
            }
            TabKind::View { .. } | TabKind::Ephemeral => {
                if it.func_args.is_some() {
                    self.error(format!("'{name}' is not a function"));
                    return Ok(ABORT);
                }
                let Some(vid) = self.view_table(&t)? else {
                    return Ok(ABORT);
                };
                let sel = self
                    .views
                    .get(&t.name.to_ascii_lowercase())
                    .map(|(_, s)| s.clone())
                    .ok_or_else(|| Error::Internal("view not computed".into()))?;
                it.tab = Some(vid);
                it.subquery = Some(Box::new(sel));
                it.is_view = true;
            }
        }
        Ok(CONTINUE)
    }

    fn schema_tab_id(&mut self, key: &str, make: impl FnOnce() -> Table) -> usize {
        if let Some(&id) = self.schema_ids.get(key) {
            return id;
        }
        let id = self.new_tab(make());
        self.schema_ids.insert(key.to_string(), id);
        id
    }

    /// `resolveFromTermToCte`: 0 no match, 1 matched, 2 error.
    fn resolve_from_term_to_cte(&mut self, it: &mut SrcItem) -> Result<u8, Error> {
        // No WITH on the stack, or prior errors (SQLite: "might have left pParse->pWith
        // in a goofy state, so go no further"), or a schema-qualified name: no match.
        if self.with.is_empty() || self.n_err > 0 || it.db.is_some() {
            return Ok(0);
        }
        let Some(name) = it.name.clone() else {
            return Ok(0);
        };
        // searchWith
        let mut found: Option<(usize, usize)> = None;
        for fi in (0..self.with.len()).rev() {
            let Some(f) = self.with.get(fi) else { break };
            if let Some(ci) = f.ctes.iter().position(|c| stricmp(&c.name, &name)) {
                found = Some((fi, ci));
                break;
            }
            if f.view {
                break;
            }
        }
        let Some((fi, ci)) = found else {
            return Ok(0);
        };
        let (cte, err) = match self.with.get(fi) {
            Some(f) => (
                f.ctes.get(ci).cloned(),
                f.cte_err.get(ci).copied().flatten(),
            ),
            None => (None, None),
        };
        let Some(cte) = cte else {
            return Ok(0);
        };
        if let Some(e) = err {
            self.error(e.replace("%s", &cte.name));
            return Ok(2);
        }
        if it.func_args.is_some() {
            self.error(format!("'{name}' is not a function"));
            return Ok(2);
        }
        let mut t = Table::new(cte.name.clone(), TabKind::Ephemeral);
        t.no_visible_rowid = true;
        let tid = self.new_tab(t);
        it.tab = Some(tid);
        it.cursor = self.cursor();
        it.is_cte = true;
        it.materialized = cte.materialized;
        if let Some(ib) = &it.indexed_by {
            self.error(format!("no such index: \"{ib}\""));
            return Ok(2);
        }
        let mut sel = cte.select.clone();
        // Recursive references: FROM terms of the UNION [ALL] terms (from the right) that
        // name the CTE share the CTE table and one cursor.
        let may_recursive = sel.op == tk::ALL || sel.op == tk::UNION;
        let op = sel.op;
        let mut rec_terms = 0usize;
        if may_recursive {
            let rec_cursor = self.cursor();
            let mut node: &mut Select = &mut sel;
            loop {
                if node.op != op {
                    break;
                }
                let mut multiple = false;
                for item in node.src.iter_mut() {
                    if item.subquery.is_none()
                        && item.db.is_none()
                        && item.name.as_deref().is_some_and(|n| stricmp(n, &cte.name))
                    {
                        if node.flags & sf::RECURSIVE != 0 {
                            multiple = true;
                            break;
                        }
                        item.tab = Some(tid);
                        item.is_recursive = true;
                        item.cursor = rec_cursor;
                        node.flags |= sf::RECURSIVE;
                    }
                }
                if multiple {
                    self.error(format!(
                        "multiple references to recursive table: {}",
                        cte.name
                    ));
                    return Ok(2);
                }
                if node.flags & sf::RECURSIVE == 0 {
                    break;
                }
                rec_terms += 1;
                node = match node.prior.as_deref_mut() {
                    Some(p) => p,
                    None => break,
                };
            }
        }
        let recursive = rec_terms > 0;
        // checkSubqueryNestingDepth: nested CTEs that allocated 1000 or more cursors
        // (pParse->nTab) count as nested that deep (SQLite's guard against exponential
        // expansion).
        let n_tab = u32::try_from(self.next_cursor - self.cursor_base).unwrap_or(u32::MAX);
        if n_tab >= 1000 {
            self.n_nest_sel = n_tab;
        }
        self.n_nest_sel += 1;
        if self.n_nest_sel >= 1000 {
            self.error("VIEWs and/or subqueries nested too deep");
            return Ok(2);
        }
        self.set_cte_err(fi, ci, Some("circular reference: %s"));
        // The CTE body sees the WITH clauses up to and including its own.
        let saved: Vec<WithFrame> = self.with.split_off(fi + 1);
        let rc = if recursive {
            // Only the non-recursive terms are expanded before the columns are known.
            let own_with = sel.with.clone();
            let Some(node) = nth_prior(&mut sel, rec_terms) else {
                return internal(
                    "recursive CTE without a non-recursive term (the leftmost SELECT always is one)",
                );
            };
            node.with = own_with;
            let rc = self.expand(node)?;
            node.with = None;
            rc
        } else {
            self.expand(&mut sel)?
        };
        self.with.truncate(fi + 1);
        if rc == ABORT {
            self.with.extend(saved);
            return Ok(2);
        }
        self.n_nest_sel = self.n_nest_sel.saturating_sub(1);
        let left = leftmost(&sel);
        let items: Vec<Item> = match &cte.cols {
            Some(cols) => {
                if left.elist.len() != cols.len() {
                    self.error(format!(
                        "table {} has {} values for {} columns",
                        cte.name,
                        left.elist.len(),
                        cols.len()
                    ));
                    self.with.extend(saved);
                    return Ok(2);
                }
                cols.iter()
                    .map(|n| Item {
                        expr: Expr::new(tk::ID, n.clone()),
                        ename: Some(n.clone()),
                        ename_kind: ENAME_NAME,
                        ..Default::default()
                    })
                    .collect()
            }
            None => left.elist.clone(),
        };
        let cols = self.columns_from_expr_list(&items)?;
        if let Some(t) = self.arena.get_mut(tid) {
            t.cols = cols;
        }
        if may_recursive {
            self.set_cte_err(
                fi,
                ci,
                Some(if recursive {
                    "multiple recursive references: %s"
                } else {
                    "recursive reference in a subquery: %s"
                }),
            );
            let rc = self.expand(&mut sel)?;
            self.with.truncate(fi + 1);
            if rc == ABORT {
                self.with.extend(saved);
                return Ok(2);
            }
        }
        self.set_cte_err(fi, ci, None);
        self.with.extend(saved);
        it.subquery = Some(Box::new(sel));
        Ok(1)
    }

    fn set_cte_err(&mut self, fi: usize, ci: usize, err: Option<&'static str>) {
        if let Some(f) = self.with.get_mut(fi)
            && let Some(slot) = f.cte_err.get_mut(ci)
        {
            *slot = err;
        }
    }

    /// `sqlite3ProcessJoin`; true on error.
    fn process_join(&mut self, p: &mut Select) -> Result<bool, Error> {
        let has_right_join = p.src.first().is_some_and(|f| f.jointype & jt::LTORJ != 0);
        let n = p.src.len();
        for i in 0..n.saturating_sub(1) {
            let Some(right) = p.src.get(i + 1) else { break };
            let Some(rtab) = right.tab.and_then(|id| self.tab(id)).cloned() else {
                continue;
            };
            let outer = right.jointype & jt::OUTER != 0;
            if right.jointype & jt::NATURAL != 0 {
                if right.using.is_some() || right.on.is_some() {
                    self.error("a NATURAL join may not have an ON or USING clause");
                    return Ok(true);
                }
                let mut using = Vec::new();
                for c in &rtab.cols {
                    if c.hidden {
                        continue;
                    }
                    if self
                        .table_and_column_index(&p.src, 0, i, &c.name, true)
                        .is_some()
                    {
                        using.push(c.name.clone());
                    }
                }
                if let Some(r) = p.src.get_mut(i + 1)
                    && !using.is_empty()
                {
                    r.using = Some(using);
                    r.synth_using = true;
                }
                if self.n_err > 0 {
                    return Ok(true);
                }
            }
            let (using, synth) = match p.src.get(i + 1) {
                Some(r) => (r.using.clone(), r.synth_using),
                None => (None, false),
            };
            if let Some(using) = using {
                for name in &using {
                    let rcol = rtab.col_index(name);
                    let left = self.table_and_column_index(&p.src, 0, i, name, synth);
                    let (Some(rcol), Some((li, lcol))) = (rcol, left) else {
                        self.error(format!(
                            "cannot join using column {name} - column not present in both tables"
                        ));
                        return Ok(true);
                    };
                    if has_right_join && self.n_err == 0 {
                        // With a RIGHT or FULL JOIN in the FROM clause, every further table
                        // on the left holding the column must name it in its own USING
                        // (SQLite then joins on a coalesce() of them); otherwise the
                        // reference is ambiguous. The error does not stop the join.
                        let mut il = li;
                        while let Some((nl, _)) =
                            self.table_and_column_index(&p.src, il + 1, i, name, synth)
                        {
                            let in_using = p.src.get(nl).is_some_and(|x| {
                                x.using
                                    .as_ref()
                                    .is_some_and(|u| u.iter().any(|c| stricmp(c, name)))
                            });
                            if !in_using {
                                self.error(format!("ambiguous reference to {name} in USING()"));
                                break;
                            }
                            il = nl;
                        }
                    }
                    let (Some(l), Some(r)) = (p.src.get(li), p.src.get(i + 1)) else {
                        continue;
                    };
                    let e1 = column_expr(l, lcol, self);
                    let e2 = column_expr(r, rcol, self);
                    let mut eq = Expr::binary(tk::EQ, e1, e2);
                    eq.flags |= if outer { ep::OUTER_ON } else { ep::INNER_ON };
                    eq.join_cursor = r.cursor;
                    p.where_ = Some(expr_and(p.where_.take(), eq));
                }
            } else if let Some(r) = p.src.get_mut(i + 1)
                && let Some(mut on) = r.on.take()
            {
                on.flags |= if outer { ep::OUTER_ON } else { ep::INNER_ON };
                on.join_cursor = r.cursor;
                p.where_ = Some(expr_and(p.where_.take(), on));
                p.flags |= sf::ON_TO_WHERE;
            }
            if outer
                && p.src
                    .iter()
                    .take(i + 1)
                    .any(|it| it.func_args.as_ref().is_some_and(|a| !a.is_empty()))
            {
                p.flags |= sf::ON_TO_WHERE;
            }
        }
        Ok(false)
    }

    /// `tableAndColumnIndex`.
    fn table_and_column_index(
        &self,
        src: &[SrcItem],
        start: usize,
        end: usize,
        col: &str,
        ignore_hidden: bool,
    ) -> Option<(usize, usize)> {
        for i in start..=end {
            let t = src
                .get(i)
                .and_then(|it| it.tab)
                .and_then(|id| self.tab(id))?;
            if let Some(c) = t.col_index(col)
                && !(ignore_hidden && t.cols.get(c).is_some_and(|x| x.hidden))
            {
                return Some((i, c));
            }
        }
        None
    }

    /// The `*` and `TABLE.*` expansion of `selectExpander`.
    fn expand_stars(&mut self, p: &mut Select) -> Result<(), Error> {
        let has_star = p.elist.iter().any(|it| {
            it.expr.op == tk::ASTERISK
                || (it.expr.op == tk::DOT
                    && it.expr.right.as_ref().is_some_and(|r| r.op == tk::ASTERISK))
        });
        if !has_star {
            return Ok(());
        }
        // The `*` of a parenthesized join (SF_NestedFrom) keeps every column, qualified, with
        // "DATABASE.TABLE.COLUMN" names, plus the USING columns and rowids of its terms.
        let sel_nested = p.flags & sf::NESTED_FROM != 0;
        let n_src = p.src.len();
        let mut out: Vec<Item> = Vec::new();
        for it in std::mem::take(&mut p.elist) {
            let star = it.expr.op == tk::ASTERISK;
            let tab_star = it.expr.op == tk::DOT
                && it.expr.right.as_ref().is_some_and(|r| r.op == tk::ASTERISK);
            if !star && !tab_star {
                out.push(it);
                continue;
            }
            let tname = if tab_star {
                it.expr.left.as_ref().map(|l| l.token.clone())
            } else {
                None
            };
            let mut table_seen = false;
            for (i, from) in p.src.iter().enumerate() {
                let Some(tid) = from.tab else { continue };
                let Some(tab) = self.tab(tid).cloned() else {
                    continue;
                };
                let tab_name = from.alias.clone().unwrap_or_else(|| tab.name.clone());
                let nested: Option<&Vec<Item>> = if from.nested_from {
                    from.subquery.as_deref().map(|s| &s.elist)
                } else {
                    None
                };
                let schema_name: Option<&str> = if nested.is_some() {
                    None
                } else {
                    if let Some(tn) = &tname
                        && !stricmp(tn, &tab_name)
                    {
                        continue;
                    }
                    Some(
                        if (from.subquery.is_some() && !from.is_view)
                            || from.is_cte
                            || from.is_recursive
                        {
                            "*"
                        } else {
                            "main"
                        },
                    )
                };
                let next_using: Option<&Vec<String>> = if sel_nested {
                    p.src.get(i + 1).and_then(|n| n.using.as_ref())
                } else {
                    None
                };
                if let Some(u) = next_using {
                    for name in u {
                        out.push(Item {
                            expr: Expr::new(tk::ID, name.clone()),
                            ename: Some(format!("..{name}")),
                            ename_kind: ENAME_TAB,
                            using_term: true,
                            ..Default::default()
                        });
                    }
                }
                let in_using = |u: Option<&Vec<String>>, n: &str| {
                    u.is_some_and(|u| u.iter().any(|x| stricmp(x, n)))
                };
                let ncol = tab.cols.len();
                let n_add = ncol + usize::from(tab.visible_rowid() && sel_nested);
                for j in 0..n_add {
                    let zname: String;
                    if j == ncol {
                        match rowid_alias(&tab) {
                            Some(a) => zname = a.to_string(),
                            None => continue,
                        }
                    } else {
                        let Some(c) = tab.cols.get(j) else { continue };
                        zname = c.name.clone();
                        if let Some(ne) = nested {
                            if ne.get(j).is_some_and(|x| x.ename_kind == ENAME_ROWID) {
                                continue;
                            }
                            if let Some(tn) = &tname
                                && !ne
                                    .get(j)
                                    .is_some_and(|x| match_ename(x, None, Some(tn), None, None))
                            {
                                continue;
                            }
                        }
                        if c.hidden {
                            continue;
                        }
                        if c.noexpand && tname.is_none() && !sel_nested {
                            continue;
                        }
                    }
                    table_seen = true;
                    if i > 0
                        && tname.is_none()
                        && !sel_nested
                        && in_using(from.using.as_ref(), &zname)
                    {
                        // In a join with a USING clause, omit columns in the using clause
                        // from the table on the right.
                        continue;
                    }
                    let right = Expr::new(tk::ID, zname.clone());
                    // Left of a RIGHT JOIN, a column named in a later USING stays unqualified
                    // (it resolves to the right-most table or a coalesce()).
                    let in_later_using = p
                        .src
                        .iter()
                        .skip(i + 1)
                        .any(|x| in_using(x.using.as_ref(), &zname));
                    let qualify = from.jointype & jt::LTORJ == 0
                        || tname.is_some()
                        || sel_nested
                        || !in_later_using;
                    let expr = if n_src > 1 && qualify {
                        let left = Expr::new(tk::ID, tab_name.clone());
                        let dot = Expr::binary(tk::DOT, left, right);
                        match schema_name {
                            Some(sn) => Expr::binary(tk::DOT, Expr::new(tk::ID, sn), dot),
                            None => dot,
                        }
                    } else {
                        right
                    };
                    let mut item = Item {
                        expr,
                        ..Default::default()
                    };
                    if sel_nested {
                        item.ename = match nested {
                            Some(ne) => ne.get(j).and_then(|x| x.ename.clone()),
                            None => {
                                Some(format!("{}.{tab_name}.{zname}", schema_name.unwrap_or("*")))
                            }
                        };
                        item.ename_kind = if j == ncol { ENAME_ROWID } else { ENAME_TAB };
                        item.no_expand = in_using(from.using.as_ref(), &zname)
                            || in_using(next_using, &zname)
                            || tab.cols.get(j).is_some_and(|c| c.noexpand);
                    } else {
                        item.ename = Some(zname);
                        item.ename_kind = ENAME_NAME;
                    }
                    out.push(item);
                }
            }
            if !table_seen {
                match tname {
                    Some(t) => self.error(format!("no such table: {t}")),
                    None => self.error("no tables specified"),
                }
            }
        }
        p.elist = out;
        Ok(())
    }

    // ------------------------------------------------------------------ resolution

    /// `resolveSelectStep` (via `sqlite3ResolveSelectNames`).
    fn resolve_select(&mut self, sel: &mut Select, outer: &mut Vec<Nc>) -> Result<u8, Error> {
        if sel.flags & sf::RESOLVED != 0 {
            return Ok(PRUNE);
        }
        if sel.flags & sf::EXPANDED == 0 {
            self.select_prep(sel, outer)?;
            return Ok(if self.n_err > 0 { ABORT } else { PRUNE });
        }
        let is_compound = sel.prior.is_some();
        // The chain from the rightmost (head) to the leftmost; `counts[k]` is the result
        // width of the k-th from the right.
        let mut ncompound = 0usize;
        let mut cur: Option<&mut Select> = Some(&mut *sel);
        let mut right_width: Option<(usize, u8, bool)> = None;
        while let Some(p) = cur {
            p.flags |= sf::RESOLVED;
            // LIMIT and OFFSET: no names visible.
            let mut empty = vec![Nc {
                win_defs: p.win_defn.clone(),
                ..Default::default()
            }];
            // SQLite keeps LIMIT and OFFSET under one TK_LIMIT node: resolveExprStep
            // aborts on that node, before either child is visited, once any error has
            // been recorded.
            if p.limit.is_some() && self.n_err > 0 {
                return Ok(ABORT);
            }
            for e in [p.limit.as_mut(), p.offset.as_mut()].into_iter().flatten() {
                if self.resolve_expr_names(&mut empty, e)? {
                    return Ok(ABORT);
                }
            }
            // FROM subqueries
            for it in p.src.iter_mut() {
                if it.is_view {
                    // SQLite resolves a fresh copy of the view's SELECT here (inlined by
                    // selectExpander); its expressions count toward pParse->nHeight on top of
                    // the expressions being resolved around it.
                    let h = it
                        .name
                        .as_deref()
                        .map(|n| self.view_inline_height(n, 0))
                        .unwrap_or(0);
                    if self.n_height.saturating_add(h) > crate::ast::MAX_EXPR_DEPTH {
                        self.error(format!(
                            "Expression tree is too large (maximum depth {})",
                            crate::ast::MAX_EXPR_DEPTH
                        ));
                        return Ok(ABORT);
                    }
                    continue;
                }
                if it.is_recursive {
                    continue;
                }
                if let Some(sub) = it.subquery.as_deref_mut()
                    && sub.flags & sf::RESOLVED == 0
                {
                    self.resolve_select(sub, outer)?;
                    if self.n_err > 0 {
                        return Ok(ABORT);
                    }
                }
            }
            let srcs = self.nc_srcs(&p.src);
            outer.push(Nc {
                srcs,
                flags: NC_ALLOW_AGG | NC_ALLOW_WIN,
                win_defs: p.win_defn.clone(),
                ..Default::default()
            });
            let r = self.resolve_select_core(p, outer, is_compound, ncompound);
            outer.pop();
            if r? == ABORT {
                return Ok(ABORT);
            }
            // Compound: the column count must agree with the SELECT to the right.
            if let Some((w, op, values)) = right_width
                && w != p.elist.len()
            {
                if values {
                    self.error("all VALUES must have the same number of terms");
                } else {
                    self.error(format!(
                        "SELECTs to the left and right of {} do not have the same number of result columns",
                        op_name(op)
                    ));
                }
                return Ok(ABORT);
            }
            if p.flags & sf::ON_TO_WHERE != 0 && self.check_on_clauses(p, outer) {
                return Ok(ABORT);
            }
            right_width = Some((p.elist.len(), p.op, p.flags & sf::VALUES != 0));
            ncompound += 1;
            cur = p.prior.as_deref_mut();
        }
        if is_compound && self.resolve_compound_order_by(sel)? {
            return Ok(ABORT);
        }
        Ok(PRUNE)
    }

    fn nc_srcs(&self, src: &[SrcItem]) -> Vec<NcSrc> {
        src.iter()
            .filter_map(|it| {
                let tab = it.tab?;
                Some(NcSrc {
                    cursor: it.cursor,
                    tab,
                    alias: it.alias.clone(),
                    using: it.using.clone(),
                    jointype: it.jointype,
                    schema_table: self
                        .tab(tab)
                        .is_some_and(|t| t.tnum == 1 && t.name == "sqlite_master"),
                    is_subquery: (it.subquery.is_some() && !it.is_view)
                        || it.is_cte
                        || it.is_recursive,
                    nested: if it.nested_from {
                        it.subquery.as_deref().map(|s| s.elist.clone())
                    } else {
                        None
                    },
                })
            })
            .collect()
    }

    /// The body of `resolveSelectStep` for one SELECT (its name context is `ncs.last()`).
    fn resolve_select_core(
        &mut self,
        p: &mut Select,
        ncs: &mut Vec<Nc>,
        is_compound: bool,
        ncompound: usize,
    ) -> Result<u8, Error> {
        // Result set
        if self.resolve_expr_list_names(ncs, &mut p.elist)? {
            return Ok(ABORT);
        }
        let flags = ncs.last().map(|n| n.flags).unwrap_or(0);
        if let Some(nc) = ncs.last_mut() {
            nc.flags &= !NC_ALLOW_WIN;
        }
        if p.group_by.is_some() || flags & NC_HAS_AGG != 0 {
            p.flags |= sf::AGGREGATE;
        } else if let Some(nc) = ncs.last_mut() {
            nc.flags &= !NC_ALLOW_AGG;
        }
        if let Some(nc) = ncs.last_mut() {
            nc.elist = Some(p.elist.clone());
            nc.flags |= NC_UE_LIST;
        }
        if let Some(h) = p.having.as_mut() {
            if p.flags & sf::AGGREGATE == 0 {
                self.error("HAVING clause on a non-aggregate query");
                return Ok(ABORT);
            }
            if self.resolve_expr_names(ncs, h)? {
                return Ok(ABORT);
            }
        }
        if let Some(nc) = ncs.last_mut() {
            nc.flags |= NC_WHERE;
        }
        if let Some(w) = p.where_.as_mut()
            && self.resolve_expr_names(ncs, w)?
        {
            return Ok(ABORT);
        }
        if let Some(nc) = ncs.last_mut() {
            nc.flags &= !NC_WHERE;
        }
        // Table-valued function arguments
        for it in p.src.iter_mut() {
            if let Some(args) = it.func_args.as_mut() {
                let mut items: Vec<Item> = args
                    .drain(..)
                    .map(|expr| Item {
                        expr,
                        ..Default::default()
                    })
                    .collect();
                let r = self.resolve_expr_list_names(ncs, &mut items)?;
                *args = items.into_iter().map(|i| i.expr).collect();
                if r {
                    return Ok(ABORT);
                }
            }
        }
        if self.resolve_order_and_group(p, ncs, is_compound, ncompound)? == ABORT {
            return Ok(ABORT);
        }
        Ok(CONTINUE)
    }

    fn resolve_order_and_group(
        &mut self,
        p: &mut Select,
        ncs: &mut Vec<Nc>,
        is_compound: bool,
        ncompound: usize,
    ) -> Result<u8, Error> {
        if let Some(nc) = ncs.last_mut() {
            nc.flags |= NC_ALLOW_AGG | NC_ALLOW_WIN;
        }
        if p.order_by.is_some() && usize::from(is_compound) <= ncompound {
            let mut ob = p.order_by.take().unwrap_or_default();
            let r = self.resolve_order_group_by(ncs, p, &mut ob, "ORDER");
            p.order_by = Some(ob);
            if r? {
                return Ok(ABORT);
            }
        }
        if let Some(nc) = ncs.last_mut() {
            nc.flags &= !NC_ALLOW_WIN;
        }
        if let Some(mut gb) = p.group_by.take() {
            let mut items: Vec<SortItem> = gb
                .drain(..)
                .map(|i| SortItem {
                    expr: i.expr,
                    ..Default::default()
                })
                .collect();
            let r = self.resolve_order_group_by(ncs, p, &mut items, "GROUP");
            let agg = items.iter().any(|i| i.expr.has(ep::AGG));
            p.group_by = Some(
                items
                    .into_iter()
                    .map(|s| Item {
                        expr: s.expr,
                        ..Default::default()
                    })
                    .collect(),
            );
            if r? {
                return Ok(ABORT);
            }
            if agg {
                self.error("aggregate functions are not allowed in the GROUP BY clause");
                return Ok(ABORT);
            }
        }
        Ok(CONTINUE)
    }

    /// `resolveOrderGroupBy` + `sqlite3ResolveOrderGroupBy`; true on error.
    fn resolve_order_group_by(
        &mut self,
        ncs: &mut Vec<Nc>,
        p: &Select,
        items: &mut [SortItem],
        ty: &str,
    ) -> Result<bool, Error> {
        let n_result = p.elist.len();
        for (i, item) in items.iter_mut().enumerate() {
            let e2 = skip_collate_and_likely(&item.expr);
            if ty == "ORDER"
                && let Some(k) = resolve_as_name(&p.elist, e2)
            {
                item.order_by_col = k;
                continue;
            }
            if let Some(v) = expr_is_integer(e2) {
                if !(1..=0xffff).contains(&v) {
                    self.error(format!(
                        "{} {ty} BY term out of range - should be between 1 and {n_result}",
                        ordinal(i + 1)
                    ));
                    return Ok(true);
                }
                item.order_by_col = u16::try_from(v).unwrap_or(0);
                continue;
            }
            item.order_by_col = 0;
            if self.resolve_expr_names(ncs, &mut item.expr)? {
                return Ok(true);
            }
            for (j, r) in p.elist.iter().enumerate() {
                if expr_compare(&item.expr, &r.expr) == 0 {
                    item.order_by_col = u16::try_from(j + 1).unwrap_or(0);
                }
            }
        }
        // sqlite3ResolveOrderGroupBy
        for (i, item) in items.iter_mut().enumerate() {
            if item.order_by_col > 0 {
                let k = usize::from(item.order_by_col);
                if k > n_result {
                    self.error(format!(
                        "{} {ty} BY term out of range - should be between 1 and {n_result}",
                        ordinal(i + 1)
                    ));
                    return Ok(true);
                }
                if let Some(orig) = p.elist.get(k - 1) {
                    resolve_alias(&mut item.expr, &orig.expr);
                }
            }
        }
        Ok(false)
    }

    /// `resolveCompoundOrderBy`; true on error.
    fn resolve_compound_order_by(&mut self, sel: &mut Select) -> Result<bool, Error> {
        let Some(mut ob) = sel.order_by.take() else {
            return Ok(false);
        };
        if ob.len() > 2000 {
            self.error("too many terms in ORDER BY clause");
            return Ok(true);
        }
        let mut done = vec![false; ob.len()];
        // From the leftmost SELECT to the rightmost.
        let chain: Vec<(Vec<Item>, Vec<NcSrc>, Vec<Window>)> = chain_left_to_right(sel)
            .into_iter()
            .map(|p| (p.elist.clone(), self.nc_srcs(&p.src), p.win_defn.clone()))
            .collect();
        for (elist, srcs, wins) in &chain {
            if done.iter().all(|d| *d) {
                break;
            }
            for (i, item) in ob.iter_mut().enumerate() {
                if done.get(i).copied().unwrap_or(true) {
                    continue;
                }
                let e = skip_collate_and_likely(&item.expr).clone();
                let col = if let Some(v) = expr_is_integer(&e) {
                    if v <= 0 || usize::try_from(v).unwrap_or(usize::MAX) > elist.len() {
                        self.error(format!(
                            "{} ORDER BY term out of range - should be between 1 and {}",
                            ordinal(i + 1),
                            elist.len()
                        ));
                        return Ok(true);
                    }
                    usize::try_from(v).unwrap_or(0)
                } else if let Some(k) = resolve_as_name(elist, &e) {
                    usize::from(k)
                } else {
                    // resolveOrderByTermToExprList: resolve a copy of the term against this
                    // SELECT (errors suppressed, sub-selects not descended), then look for an
                    // equal result expression.
                    let mut dup = e.clone();
                    let mut ncs = vec![Nc {
                        srcs: srcs.clone(),
                        flags: NC_ALLOW_AGG | NC_UE_LIST | NC_NO_SELECT,
                        elist: Some(elist.clone()),
                        win_defs: wins.clone(),
                        n_err: 0,
                    }];
                    self.suppress += 1;
                    let failed = self.resolve_expr_names(&mut ncs, &mut dup);
                    self.suppress -= 1;
                    if failed? {
                        0
                    } else {
                        elist
                            .iter()
                            .position(|it| expr_compare_full(Some(&it.expr), Some(&dup), -1) < 2)
                            .map(|k| k + 1)
                            .unwrap_or(0)
                    }
                };
                if col > 0 {
                    item.order_by_col = u16::try_from(col).unwrap_or(0);
                    if let Some(d) = done.get_mut(i) {
                        *d = true;
                    }
                }
            }
        }
        if let Some(i) = done.iter().position(|d| !d) {
            self.error(format!(
                "{} ORDER BY term does not match any column in the result set",
                ordinal(i + 1)
            ));
            return Ok(true);
        }
        sel.order_by = Some(ob);
        Ok(false)
    }

    /// `sqlite3ResolveExprNames`; true on error.
    fn resolve_expr_names(&mut self, ncs: &mut Vec<Nc>, e: &mut Expr) -> Result<bool, Error> {
        // pParse->nHeight: the heights of the expressions being resolved, nested through
        // subqueries and views, must stay within SQLITE_MAX_EXPR_DEPTH.
        let h = crate::ast::expr_height(e);
        self.n_height = self.n_height.saturating_add(h);
        if self.n_height > crate::ast::MAX_EXPR_DEPTH {
            self.error(format!(
                "Expression tree is too large (maximum depth {})",
                crate::ast::MAX_EXPR_DEPTH
            ));
            self.n_height -= h;
            return Ok(true);
        }
        let r = self.resolve_expr_names_inner(ncs, e);
        self.n_height -= h;
        r
    }

    fn resolve_expr_names_inner(&mut self, ncs: &mut Vec<Nc>, e: &mut Expr) -> Result<bool, Error> {
        let saved = ncs
            .last()
            .map(|n| n.flags & (NC_HAS_AGG | NC_HAS_WIN))
            .unwrap_or(0);
        if let Some(nc) = ncs.last_mut() {
            nc.flags &= !(NC_HAS_AGG | NC_HAS_WIN);
        }
        let before = ncs.last().map(|n| n.n_err).unwrap_or(0);
        self.walk_expr(ncs, e)?;
        let f = ncs
            .last()
            .map(|n| n.flags & (NC_HAS_AGG | NC_HAS_WIN))
            .unwrap_or(0);
        if f & NC_HAS_AGG != 0 {
            e.flags |= ep::AGG;
        }
        if f & NC_HAS_WIN != 0 {
            e.flags |= ep::WIN;
        }
        if let Some(nc) = ncs.last_mut() {
            nc.flags |= saved;
        }
        let nc_err = ncs.last().map(|n| n.n_err).unwrap_or(0);
        Ok(nc_err > before || self.n_err > 0)
    }

    /// `sqlite3ResolveExprListNames`; true on error.
    fn resolve_expr_list_names(
        &mut self,
        ncs: &mut Vec<Nc>,
        list: &mut [Item],
    ) -> Result<bool, Error> {
        let mut saved = ncs
            .last()
            .map(|n| n.flags & (NC_HAS_AGG | NC_HAS_WIN))
            .unwrap_or(0);
        if let Some(nc) = ncs.last_mut() {
            nc.flags &= !(NC_HAS_AGG | NC_HAS_WIN);
        }
        for it in list.iter_mut() {
            self.walk_expr(ncs, &mut it.expr)?;
            let f = ncs
                .last()
                .map(|n| n.flags & (NC_HAS_AGG | NC_HAS_WIN))
                .unwrap_or(0);
            if f != 0 {
                if f & NC_HAS_AGG != 0 {
                    it.expr.flags |= ep::AGG;
                }
                if f & NC_HAS_WIN != 0 {
                    it.expr.flags |= ep::WIN;
                }
                saved |= f;
                if let Some(nc) = ncs.last_mut() {
                    nc.flags &= !(NC_HAS_AGG | NC_HAS_WIN);
                }
            }
            if self.n_err > 0 {
                return Ok(true);
            }
        }
        if let Some(nc) = ncs.last_mut() {
            nc.flags |= saved;
        }
        Ok(false)
    }

    /// `walkExpr` with `resolveExprStep`.
    fn walk_expr(&mut self, ncs: &mut Vec<Nc>, e: &mut Expr) -> Result<u8, Error> {
        self.depth += 1;
        if self.depth > MAX_RECURSION {
            return internal(
                "nesting beyond SQLite's limits (VIEW/subquery nesting and expression height are capped at 1000 before this)",
            );
        }
        let r = self.walk_expr_inner(ncs, e);
        self.depth -= 1;
        r
    }

    fn walk_expr_inner(&mut self, ncs: &mut Vec<Nc>, e: &mut Expr) -> Result<u8, Error> {
        let rc = self.resolve_expr_step(ncs, e)?;
        if rc != CONTINUE {
            return Ok(rc & ABORT);
        }
        if e.op == tk::COLUMN || e.op == tk::STRING || e.op == tk::TRUEFALSE {
            return Ok(CONTINUE);
        }
        if let Some(l) = e.left.as_deref_mut()
            && self.walk_expr(ncs, l)? == ABORT
        {
            return Ok(ABORT);
        }
        if let Some(r) = e.right.as_deref_mut() {
            return Ok(self.walk_expr(ncs, r)? & ABORT);
        }
        if let Some(s) = e.select.as_deref_mut() {
            if self.walk_select(ncs, s)? == ABORT {
                return Ok(ABORT);
            }
        } else if let Some(list) = e.list.as_mut() {
            for x in list.iter_mut() {
                if self.walk_expr(ncs, x)? == ABORT {
                    return Ok(ABORT);
                }
            }
        }
        Ok(CONTINUE)
    }

    /// `sqlite3WalkSelect` with `resolveSelectStep`.
    fn walk_select(&mut self, ncs: &mut Vec<Nc>, s: &mut Select) -> Result<u8, Error> {
        // NC_NoSelect: the walker has no select callback (sub-selects are not descended).
        if ncs.last().is_some_and(|n| n.flags & NC_NO_SELECT != 0) {
            return Ok(CONTINUE);
        }
        let rc = self.resolve_select(s, ncs)?;
        Ok(if rc == ABORT { ABORT } else { CONTINUE })
    }

    fn resolve_expr_step(&mut self, ncs: &mut Vec<Nc>, e: &mut Expr) -> Result<u8, Error> {
        match e.op {
            tk::NOTNULL | tk::ISNULL => {
                if let Some(l) = e.left.as_deref_mut() {
                    self.walk_expr(ncs, l)?;
                }
                return Ok(PRUNE);
            }
            tk::ID | tk::DOT => {
                let (db, tab, col, rq) = if e.op == tk::ID {
                    (None, None, e.token.clone(), e.flags)
                } else {
                    let left = e.left.as_deref();
                    let right = e.right.as_deref();
                    match right {
                        Some(r) if r.op == tk::ID => (
                            None,
                            left.map(|l| l.token.clone()),
                            r.token.clone(),
                            r.flags,
                        ),
                        Some(r) if r.op == tk::DOT => (
                            left.map(|l| l.token.clone()),
                            r.left.as_ref().map(|x| x.token.clone()),
                            r.right
                                .as_ref()
                                .map(|x| x.token.clone())
                                .unwrap_or_default(),
                            r.right.as_ref().map(|x| x.flags).unwrap_or(0),
                        ),
                        _ => return internal("malformed column reference"),
                    }
                };
                return self.lookup_name(ncs, db.as_deref(), tab.as_deref(), &col, rq, e);
            }
            tk::FUNCTION => return self.resolve_function(ncs, e),
            tk::EXISTS_E | tk::SELECT_E | tk::IN_E => {
                if e.select.is_some() {
                    self.not_valid(ncs, "subqueries");
                }
                if let Some(s) = e.select.as_deref_mut() {
                    self.walk_select(ncs, s)?;
                }
            }
            tk::VARIABLE => {
                // A view with a parameter does not load ("parameters are not allowed in
                // views"); a CHECK constraint or generated column reports it here.
                self.not_valid(ncs, "parameters");
            }
            tk::RAISE_E => {
                let flags = ncs.last().map(|n| n.flags).unwrap_or(0);
                if flags & (NC_IS_CHECK | NC_GEN_COL) != 0 {
                    self.error("RAISE() may only be used within a trigger-program");
                    return Ok(ABORT);
                }
                // In a view's result columns go-sqlite3's SQLite reports nothing (observed
                // with the Go build: the view's columns are listed).
                return Ok(PRUNE);
            }
            tk::IS | tk::ISNOT => {
                let is_id = e
                    .right
                    .as_deref()
                    .map(skip_collate)
                    .is_some_and(|r| r.op == tk::ID || r.op == tk::TRUEFALSE);
                if is_id && let Some(r) = e.right.as_deref_mut() {
                    {
                        let depth = collate_depth(r);
                        let Some(target) = descend(r, depth) else {
                            return internal("malformed IS operand");
                        };
                        if self.resolve_expr_step(ncs, target)? == ABORT {
                            return Ok(ABORT);
                        }
                        if target.op == tk::TRUEFALSE {
                            e.op2 = e.op;
                            e.op = tk::TRUTH;
                            return Ok(CONTINUE);
                        }
                    }
                }
                self.row_value_check(e);
            }
            tk::BETWEEN_E | tk::EQ | tk::NE | tk::LT | tk::LE | tk::GT | tk::GE => {
                self.row_value_check(e)
            }
            _ => {}
        }
        Ok(if self.n_err > 0 { ABORT } else { CONTINUE })
    }

    /// The largest `pParse->nHeight` increase while SQLite resolves an inlined copy of view
    /// `name` (memoized per view).
    fn view_inline_height(&mut self, name: &str, depth: u32) -> u32 {
        let key = name.to_ascii_lowercase();
        if let Some(&h) = self.inline_heights.get(&key) {
            return h;
        }
        let Some(t) = self.schema.find_table(name) else {
            return 0;
        };
        let TabKind::View { select, .. } = &t.kind else {
            return 0;
        };
        let select = select.clone();
        // A circular view is reported elsewhere; stop the walk.
        self.inline_heights.insert(key.clone(), 0);
        let h = if depth > 4000 {
            0
        } else {
            self.select_inline_height(&select, depth + 1)
        };
        self.inline_heights.insert(key, h);
        h
    }

    /// `select_inline_height` of a SELECT (and its compound priors): its FROM terms resolved
    /// at the current height, each expression adding its own height while the subqueries in
    /// it are resolved.
    fn select_inline_height(&mut self, sel: &Select, depth: u32) -> u32 {
        let mut best = 0u32;
        let mut p = Some(sel);
        while let Some(s) = p {
            for it in &s.src {
                let h = match (&it.subquery, &it.name) {
                    (Some(sub), _) => self.select_inline_height(sub, depth + 1),
                    (None, Some(n))
                        if it
                            .db
                            .as_deref()
                            .is_none_or(|d| d.eq_ignore_ascii_case("main")) =>
                    {
                        self.view_inline_height(n, depth + 1)
                    }
                    _ => 0,
                };
                best = best.max(h);
            }
            let mut exprs: Vec<&Expr> = Vec::new();
            exprs.extend(s.elist.iter().map(|i| &i.expr));
            exprs.extend(s.group_by.iter().flatten().map(|i| &i.expr));
            exprs.extend(s.order_by.iter().flatten().map(|i| &i.expr));
            exprs.extend(
                [s.where_.as_ref(), s.having.as_ref(), s.limit.as_ref()]
                    .into_iter()
                    .flatten(),
            );
            for e in exprs {
                let h = crate::ast::expr_height(e).saturating_add(self.expr_sub_height(e, depth));
                best = best.max(h);
            }
            p = s.prior.as_deref();
        }
        best
    }

    /// The largest height reached by the subqueries inside `e` while `e` is resolved.
    fn expr_sub_height(&mut self, e: &Expr, depth: u32) -> u32 {
        let mut best = 0u32;
        if let Some(s) = e.select.as_deref() {
            best = best.max(self.select_inline_height(s, depth + 1));
        }
        for x in [e.left.as_deref(), e.right.as_deref()]
            .into_iter()
            .flatten()
        {
            best = best.max(self.expr_sub_height(x, depth));
        }
        for x in e.list.iter().flatten() {
            best = best.max(self.expr_sub_height(x, depth));
        }
        best
    }

    /// `sqlite3ResolveNotValid` for what CHECK constraints and generated columns may not use.
    fn not_valid(&mut self, ncs: &mut [Nc], what: &str) {
        let flags = ncs.last().map(|n| n.flags).unwrap_or(0);
        let place = if flags & NC_IS_CHECK != 0 {
            "CHECK constraints"
        } else if flags & NC_GEN_COL != 0 {
            "generated columns"
        } else {
            return;
        };
        self.error(format!("{what} prohibited in {place}"));
        if let Some(nc) = ncs.last_mut() {
            nc.n_err += 1;
        }
    }

    fn row_value_check(&mut self, e: &Expr) {
        let n_left = vector_size(e.left.as_deref());
        let n_right = if e.op == tk::BETWEEN_E {
            let l = e.list.as_ref();
            let a = vector_size(l.and_then(|v| v.first()));
            if a == n_left {
                vector_size(l.and_then(|v| v.get(1)))
            } else {
                a
            }
        } else {
            vector_size(e.right.as_deref())
        };
        if n_left != n_right {
            self.error("row value misused");
        }
    }

    /// `lookupName`.
    fn lookup_name(
        &mut self,
        ncs: &mut [Nc],
        db: Option<&str>,
        tab: Option<&str>,
        col: &str,
        rflags: u32,
        e: &mut Expr,
    ) -> Result<u8, Error> {
        let schema_any = db == Some("*");
        let db_main = db.is_some_and(|d| stricmp(d, "main"));
        let top = ncs.len();
        let mut cnt = 0usize;
        let mut matched: Option<(i32, i32, usize)> = None;
        let mut alias_hit: Option<(Expr, bool)> = None;
        // Columns of a FULL JOIN ... USING match (pFJMatch): they become a coalesce().
        let mut fj: Option<Vec<Expr>> = None;
        for level in (0..top).rev() {
            let Some(nc) = ncs.get(level) else { break };
            let mut cnt_tab = 0usize;
            let mut rowid_match: Option<(&NcSrc, i32)> = None;
            let mut pmatch: Option<&NcSrc> = None;
            for s in &nc.srcs {
                let Some(t) = self.tab(s.tab) else { continue };
                if let Some(ne) = &s.nested {
                    // A parenthesized join: match its "DATABASE.TABLE.COLUMN" result names.
                    let mut hit = false;
                    for (j, x) in ne.iter().enumerate() {
                        let mut b_rowid = false;
                        if !match_ename(x, Some(col), tab, db, Some(&mut b_rowid)) {
                            continue;
                        }
                        let jj = i32::try_from(j).unwrap_or(-1);
                        if !b_rowid {
                            if cnt > 0 {
                                let in_using = s
                                    .using
                                    .as_ref()
                                    .is_some_and(|u| u.iter().any(|x| stricmp(x, col)));
                                if !in_using || pmatch.is_some_and(|m| std::ptr::eq(m, s)) {
                                    fj = None;
                                } else if s.jointype & jt::RIGHT == 0 {
                                    continue;
                                } else if s.jointype & jt::LEFT == 0 {
                                    cnt = 0;
                                    fj = None;
                                } else if let Some(m) = matched {
                                    fj.get_or_insert_with(Vec::new).push(fj_column(m));
                                }
                            }
                            cnt += 1;
                            hit = true;
                            matched = Some((s.cursor, jj, s.tab));
                        } else if cnt > 0 {
                            continue;
                        } else {
                            rowid_match = Some((s, jj));
                        }
                        cnt_tab += 1;
                        pmatch = Some(s);
                        if x.using_term {
                            break;
                        }
                    }
                    if hit || tab.is_none() {
                        continue;
                    }
                }
                if let Some(tn) = tab {
                    if db.is_some() {
                        // `pTab->pSchema != pSchema`: subqueries match only "*", tables only main.
                        if (s.is_subquery && !schema_any) || (!s.is_subquery && !db_main) {
                            continue;
                        }
                    }
                    if let Some(a) = &s.alias {
                        if !stricmp(tn, a) {
                            continue;
                        }
                    } else if !stricmp(tn, &t.name)
                        && (!s.schema_table || !valid_schema_table_name(tn))
                    {
                        continue;
                    }
                }
                if let Some(j) = t.col_index(col) {
                    if cnt > 0 {
                        let in_using = s
                            .using
                            .as_ref()
                            .is_some_and(|u| u.iter().any(|x| stricmp(x, col)));
                        if !in_using {
                            // Two tables with the column, not joined by USING: ambiguous.
                            fj = None;
                        } else if s.jointype & jt::RIGHT == 0 {
                            // An INNER or LEFT JOIN: use the left-most table.
                            continue;
                        } else if s.jointype & jt::LEFT == 0 {
                            // A RIGHT JOIN: use the right-most table.
                            cnt = 0;
                            fj = None;
                        } else if let Some(m) = matched {
                            // A FULL JOIN: gather the matches for a coalesce().
                            fj.get_or_insert_with(Vec::new).push(fj_column(m));
                        }
                    }
                    cnt += 1;
                    pmatch = Some(s);
                    let icol = if i32::try_from(j).ok() == Some(t.ipkey) {
                        -1
                    } else {
                        i32::try_from(j).unwrap_or(-1)
                    };
                    matched = Some((s.cursor, icol, s.tab));
                }
                if cnt == 0 && t.visible_rowid() {
                    cnt_tab += 1;
                    rowid_match = Some((s, -1));
                    pmatch = Some(s);
                }
            }
            if cnt == 0 && cnt_tab >= 1 && nc.flags & NC_GEN_COL == 0 && is_rowid(col) {
                cnt = cnt_tab;
                if let Some((s, icol)) = rowid_match {
                    matched = Some((s.cursor, icol, s.tab));
                }
            }
            let _ = pmatch;
            if cnt == 0 && nc.flags & NC_UE_LIST != 0 && tab.is_none() {
                let allow_agg = nc.flags & NC_ALLOW_AGG != 0;
                let allow_win = nc.flags & NC_ALLOW_WIN != 0;
                if let Some(list) = &nc.elist
                    && let Some(item) = list.iter().find(|it| {
                        it.ename_kind == ENAME_NAME
                            && it.ename.as_deref().is_some_and(|n| stricmp(n, col))
                    })
                {
                    let orig = &item.expr;
                    let name = item.ename.clone().unwrap_or_default();
                    if !allow_agg && orig.has(ep::AGG) {
                        self.error(format!("misuse of aliased aggregate {name}"));
                        return Ok(ABORT);
                    }
                    if orig.has(ep::WIN) && (!allow_win || level + 1 != top) {
                        self.error(format!("misuse of aliased window function {name}"));
                        return Ok(ABORT);
                    }
                    if vector_size(Some(orig)) != 1 {
                        self.error("row value misused");
                        return Ok(ABORT);
                    }
                    alias_hit = Some((orig.clone(), false));
                    cnt = 1;
                }
            }
            if cnt > 0 {
                break;
            }
        }
        if let Some((orig, _)) = alias_hit {
            resolve_alias(e, &orig);
            return Ok(PRUNE);
        }
        if cnt == 0 && tab.is_none() {
            if rflags & ep::DBL_QUOTED != 0 {
                // A double-quoted identifier that matches no column is a string literal.
                e.op = tk::STRING;
                e.left = None;
                e.right = None;
                return Ok(PRUNE);
            }
            if rflags & (ep::QUOTED | ep::INT_VALUE) == 0 && is_true_or_false(col) {
                e.op = tk::TRUEFALSE;
                return Ok(PRUNE);
            }
        }
        if cnt != 1
            && let Some(mut list) = fj.take()
            && list.len() + 1 == cnt
            && let Some(m) = matched
        {
            list.push(fj_column(m));
            e.op = tk::FUNCTION;
            e.token = "coalesce".to_string();
            e.left = None;
            e.right = None;
            e.list = Some(list);
            e.aff = AFF_DEFER;
            return Ok(PRUNE);
        }
        if cnt != 1 {
            let what = if cnt == 0 {
                "no such column"
            } else {
                "ambiguous column name"
            };
            let msg = match (db, tab) {
                (Some(d), Some(t)) => format!("{what}: {d}.{t}.{col}"),
                (None, Some(t)) => format!("{what}: {t}.{col}"),
                _ if cnt == 0 && rflags & ep::DBL_QUOTED != 0 => {
                    format!("{what}: \"{col}\" - should this be a string literal in single-quotes?")
                }
                _ => format!("{what}: {col}"),
            };
            self.error(msg);
            if let Some(nc) = ncs.last_mut() {
                nc.n_err += 1;
            }
            e.op = tk::NULL;
            e.left = None;
            e.right = None;
            return Ok(ABORT);
        }
        let Some((cursor, icol, table)) = matched else {
            return internal("lookup without a match");
        };
        e.op = tk::COLUMN;
        e.left = None;
        e.right = None;
        e.col = Some(ColRef {
            cursor,
            icol,
            table,
        });
        Ok(PRUNE)
    }

    /// The TK_FUNCTION case of `resolveExprStep`.
    fn resolve_function(&mut self, ncs: &mut Vec<Nc>, e: &mut Expr) -> Result<u8, Error> {
        let n = e.list.as_ref().map(Vec::len).unwrap_or(0);
        let n_i = i32::try_from(n).unwrap_or(i32::MAX);
        let name = e.token.clone();
        let saved_allow = ncs
            .last()
            .map(|x| x.flags & (NC_ALLOW_AGG | NC_ALLOW_WIN))
            .unwrap_or(0);
        let win_is_window = e.win.as_ref().is_some_and(|w| w.frame_type != tk::FILTER);
        let mut no_such_func = false;
        let mut wrong_num_args = false;
        let mut is_agg = false;
        let def = match functions::find(&name, n_i) {
            Some(d) => Some(d),
            None => {
                if functions::find(&name, -2).is_some() {
                    wrong_num_args = true;
                } else {
                    no_such_func = true;
                }
                None
            }
        };
        if let Some(d) = def {
            is_agg = d.is_agg;
            if d.is_unlikely() {
                e.flags |= ep::UNLIKELY;
                if n == 2 {
                    let ok = e.list.as_ref().and_then(|l| l.get(1)).is_some_and(|a| {
                        a.op == tk::FLOAT && a.token.parse::<f64>().is_ok_and(|r| r <= 1.0)
                    });
                    if !ok {
                        self.error(format!(
                            "second argument to {name}() must be a constant between 0.0 and 1.0"
                        ));
                        if let Some(nc) = ncs.last_mut() {
                            nc.n_err += 1;
                        }
                    }
                }
            }
            if d.flags & DIRECT_ONLY != 0 {
                self.error(format!("unsafe use of {name}()"));
            }
            if d.flags & SQLITE_DETERMINISTIC == 0 {
                let flags = ncs.last().map(|x| x.flags).unwrap_or(0);
                if flags & NC_GEN_COL != 0 {
                    self.not_valid(ncs, "non-deterministic functions");
                }
            }
        }
        if no_such_func && self.init_busy {
            // sqlite3InitCallback: an unknown function in the schema is not an error.
            no_such_func = false;
        }
        let flags = ncs.last().map(|x| x.flags).unwrap_or(0);
        if def.is_some_and(|d| !d.has_value()) && win_is_window {
            self.error(format!("{name}() may not be used as a window function"));
            bump(ncs);
        } else if (is_agg && flags & NC_ALLOW_AGG == 0)
            || (is_agg && def.is_some_and(|d| d.is_window()) && !win_is_window)
            || (is_agg && win_is_window && flags & NC_ALLOW_WIN == 0)
        {
            let ty = if def.is_some_and(|d| d.is_window()) || win_is_window {
                "window"
            } else {
                "aggregate"
            };
            self.error(format!("misuse of {ty} function {name}()"));
            bump(ncs);
            is_agg = false;
        } else if no_such_func {
            self.error(format!("no such function: {name}"));
            bump(ncs);
        } else if wrong_num_args {
            self.error(format!("wrong number of arguments to function {name}()"));
            bump(ncs);
        } else if !is_agg && e.has(ep::WIN_FUNC) {
            self.error(format!(
                "FILTER may not be used with non-aggregate {name}()"
            ));
            bump(ncs);
        } else if !is_agg && e.agg_order.is_some() {
            self.error(format!(
                "ORDER BY may not be used with non-aggregate {name}()"
            ));
            bump(ncs);
        }
        if is_agg && let Some(nc) = ncs.last_mut() {
            nc.flags &= !(NC_ALLOW_WIN | if win_is_window { 0 } else { NC_ALLOW_AGG });
        }
        if let Some(list) = e.list.as_mut() {
            for x in list.iter_mut() {
                if self.walk_expr(ncs, x)? == ABORT {
                    break;
                }
            }
        }
        if is_agg {
            if let Some(ob) = e.agg_order.as_mut() {
                for x in ob.iter_mut() {
                    if self.walk_expr(ncs, &mut x.expr)? == ABORT {
                        break;
                    }
                }
            }
            if win_is_window && self.n_err == 0 {
                let defs = ncs.last().map(|x| x.win_defs.clone()).unwrap_or_default();
                if let Some(w) = e.win.as_deref_mut() {
                    self.window_update(&defs, w, def.map(|d| d.name).unwrap_or(""))?;
                    for x in w.partition.iter_mut().flatten() {
                        if self.walk_expr(ncs, x)? == ABORT {
                            break;
                        }
                    }
                    for x in w.order_by.iter_mut().flatten() {
                        if self.walk_expr(ncs, &mut x.expr)? == ABORT {
                            break;
                        }
                    }
                    if let Some(f) = w.filter.as_deref_mut() {
                        self.walk_expr(ncs, f)?;
                    }
                }
                if let Some(nc) = ncs.last_mut() {
                    nc.flags |= NC_HAS_WIN;
                }
            } else {
                e.op = tk::AGG_FUNCTION;
                if e.has(ep::WIN_FUNC)
                    && let Some(f) = e.win.as_deref_mut().and_then(|w| w.filter.as_deref_mut())
                {
                    self.walk_expr(ncs, f)?;
                }
                // The aggregate belongs to the innermost query whose FROM it references.
                let refs = agg_refs(e);
                let mut level = ncs.len().saturating_sub(1);
                while let Some(nc) = ncs.get(level) {
                    let mine = refs.iter().any(|c| nc.srcs.iter().any(|s| s.cursor == *c));
                    if mine || refs.is_empty() || level == 0 {
                        // sqlite3ReferencesSrcList: 1 (references it) or -1 (no column).
                        if (mine || refs.is_empty())
                            && let Some(nc) = ncs.get_mut(level)
                        {
                            nc.flags |= NC_HAS_AGG;
                        }
                        break;
                    }
                    level -= 1;
                }
            }
            if let Some(nc) = ncs.last_mut() {
                nc.flags |= saved_allow;
            }
        }
        Ok(PRUNE)
    }

    /// `sqlite3WindowUpdate` (errors only; frames do not change view columns).
    fn window_update(&mut self, defs: &[Window], w: &mut Window, func: &str) -> Result<(), Error> {
        if w.over_name_only {
            let name = w.base.clone().unwrap_or_default();
            match defs
                .iter()
                .find(|d| d.name.as_deref().is_some_and(|n| stricmp(n, &name)))
            {
                None => {
                    self.error(format!("no such window: {name}"));
                    return Ok(());
                }
                Some(d) => {
                    w.partition = d.partition.clone();
                    w.order_by = d.order_by.clone();
                    w.start = d.start.clone();
                    w.end = d.end.clone();
                    w.frame_type = d.frame_type;
                    w.implicit_frame = d.implicit_frame;
                    w.e_start = d.e_start;
                    w.e_end = d.e_end;
                    w.e_exclude = d.e_exclude;
                }
            }
        } else if let Some(base) = w.base.clone() {
            match defs
                .iter()
                .find(|d| d.name.as_deref().is_some_and(|n| stricmp(n, &base)))
            {
                None => self.error(format!("no such window: {base}")),
                Some(d) => {
                    let err = if w.partition.is_some() {
                        Some("PARTITION clause")
                    } else if d.order_by.is_some() && w.order_by.is_some() {
                        Some("ORDER BY clause")
                    } else if !d.implicit_frame {
                        Some("frame specification")
                    } else {
                        None
                    };
                    match err {
                        Some(z) => self.error(format!("cannot override {z} of window: {base}")),
                        None => {
                            w.partition = d.partition.clone();
                            if d.order_by.is_some() {
                                w.order_by = d.order_by.clone();
                            }
                        }
                    }
                }
            }
        }
        if w.frame_type == tk::RANGE
            && (w.start.is_some() || w.end.is_some())
            && w.order_by.as_ref().is_none_or(|o| o.len() != 1)
        {
            self.error("RANGE with offset PRECEDING/FOLLOWING requires one ORDER BY expression");
        } else if functions::find(func, -2).is_some_and(|d| d.is_window()) && w.filter.is_some() {
            self.error("FILTER clause may only be used with aggregate window functions");
        }
        Ok(())
    }

    // ------------------------------------------------------------------ type information

    /// `sqlite3SelectAddTypeInfo`: column types of every subquery in FROM (and in
    /// expressions), innermost first.
    fn add_type_info(&mut self, sel: &mut Select) -> Result<(), Error> {
        if sel.flags & sf::HAS_TYPE_INFO != 0 {
            return Ok(());
        }
        let mut cur: Option<&mut Select> = Some(sel);
        while let Some(p) = cur {
            if p.flags & sf::HAS_TYPE_INFO != 0 {
                break;
            }
            let mut exprs: Vec<&mut Expr> = Vec::new();
            exprs.extend(p.elist.iter_mut().map(|i| &mut i.expr));
            exprs.extend(p.where_.as_mut());
            exprs.extend(p.group_by.iter_mut().flatten().map(|i| &mut i.expr));
            exprs.extend(p.having.as_mut());
            exprs.extend(p.order_by.iter_mut().flatten().map(|i| &mut i.expr));
            exprs.extend(p.limit.as_mut());
            exprs.extend(p.offset.as_mut());
            for e in exprs {
                self.type_info_expr(e)?;
            }
            for it in p.src.iter_mut() {
                for a in it.func_args.iter_mut().flatten() {
                    self.type_info_expr(a)?;
                }
                if it.is_view || it.is_recursive {
                    continue;
                }
                if let Some(sub) = it.subquery.as_deref_mut() {
                    self.add_type_info(sub)?;
                }
            }
            for it in p.src.iter() {
                if it.is_view || it.is_recursive {
                    continue;
                }
                if let (Some(sub), Some(tid)) = (it.subquery.as_deref(), it.tab) {
                    self.subquery_column_types(tid, sub, AFF_NONE)?;
                }
            }
            p.flags |= sf::HAS_TYPE_INFO;
            cur = p.prior.as_deref_mut();
        }
        Ok(())
    }

    fn type_info_expr(&mut self, e: &mut Expr) -> Result<(), Error> {
        for x in [e.left.as_deref_mut(), e.right.as_deref_mut()]
            .into_iter()
            .flatten()
        {
            self.type_info_expr(x)?;
        }
        if let Some(s) = e.select.as_deref_mut() {
            self.add_type_info(s)?;
        }
        for x in e.list.iter_mut().flatten() {
            self.type_info_expr(x)?;
        }
        for x in e.agg_order.iter_mut().flatten() {
            self.type_info_expr(&mut x.expr)?;
        }
        Ok(())
    }

    /// `sqlite3ColumnsFromExprList`.
    fn columns_from_expr_list(&mut self, list: &[Item]) -> Result<Vec<Column>, Error> {
        // The name each result column starts from (before the uniqueness loop): with
        // deterministic suffixes the counter also steps over the names of later columns.
        let mut initial: Vec<String> = Vec::with_capacity(list.len());
        for (i, it) in list.iter().enumerate() {
            initial.push(self.initial_column_name(i, it)?);
        }
        // SQLite's hash table of the names assigned so far (keys compared as
        // `sqlite3StrICmp`: ASCII case folded), with the column that holds each; and the
        // names the later columns start from (counted, as several may share one). Hashed, so
        // a view of SQLite's maximum of 2,000 same-named columns stays quadratic at worst.
        let key = |n: &str| n.to_ascii_lowercase();
        let mut assigned: HashMap<String, usize> = HashMap::with_capacity(list.len());
        let mut later: HashMap<String, usize> = HashMap::new();
        if self.deterministic_suffixes {
            for n in &initial {
                *later.entry(key(n)).or_insert(0) += 1;
            }
        }
        let mut cols: Vec<Column> = Vec::with_capacity(list.len());
        for (it, name) in list.iter().zip(initial.iter()) {
            if self.deterministic_suffixes {
                let k = key(name);
                if let Some(c) = later.get_mut(&k) {
                    *c -= 1;
                    if *c == 0 {
                        later.remove(&k);
                    }
                }
            }
            let mut name = name.clone();
            let mut cnt = 0u64;
            let mut noexpand = false;
            while let Some(&k) = assigned.get(&key(&name)) {
                if list.get(k).is_some_and(|x| x.using_term) {
                    noexpand = true;
                }
                let n = suffix_base_len(&name);
                // zName = "%.*z:%u" with ++cnt; then, once cnt > 3, cnt is redrawn from
                // sqlite3_randomness.
                cnt = if cnt >= RANDOM_SUFFIX_BASE {
                    cnt + 1
                } else {
                    u64::from((cnt as u32).wrapping_add(1))
                };
                let base = name.get(..n).unwrap_or_default().to_string();
                name = format!("{base}:{cnt}");
                if cnt > 3 {
                    if self.deterministic_suffixes {
                        // ADR-017: the draw is the counter, advanced until the next name
                        // (`base:cnt+1`) is none of the names already assigned and none of
                        // the names the later columns start from, so that it can neither
                        // collide nor rename a later column (`a:5` written by the user).
                        loop {
                            let next = key(&format!("{base}:{}", cnt + 1));
                            if assigned.contains_key(&next) || later.contains_key(&next) {
                                cnt += 1;
                            } else {
                                break;
                            }
                        }
                    } else {
                        self.random_draws += 1;
                        cnt = RANDOM_SUFFIX_BASE + self.random_draws * 2;
                    }
                }
            }
            assigned.insert(key(&name), cols.len());
            cols.push(Column {
                name,
                noexpand: noexpand || it.no_expand,
                ..Default::default()
            });
        }
        Ok(cols)
    }

    /// The name `sqlite3ColumnsFromExprList` starts from for result column `i`.
    fn initial_column_name(&self, i: usize, it: &Item) -> Result<String, Error> {
        let name: Option<String> = if it.ename_kind == ENAME_NAME && it.ename.is_some() {
            it.ename.clone()
        } else {
            let mut x = skip_collate_and_likely(&it.expr);
            while x.op == tk::DOT {
                match &x.right {
                    Some(r) => x = r,
                    None => break,
                }
            }
            if x.op == tk::COLUMN {
                let c = x
                    .col
                    .ok_or_else(|| Error::Internal("column without table".into()))?;
                let t = self
                    .tab(c.table)
                    .ok_or_else(|| Error::Internal("column table".into()))?;
                let icol = if c.icol < 0 { t.ipkey } else { c.icol };
                Some(
                    match usize::try_from(icol).ok().and_then(|k| t.cols.get(k)) {
                        Some(col) => col.name.clone(),
                        None => "rowid".to_string(),
                    },
                )
            } else if x.op == tk::ID {
                Some(x.token.clone())
            } else {
                // The original text of the expression (or the nested FROM span).
                it.ename.clone()
            }
        };
        Ok(match name {
            Some(n) if !is_true_or_false(&n) => n,
            _ => format!("column{}", i + 1),
        })
    }

    /// `sqlite3SubqueryColumnTypes`.
    fn subquery_column_types(&mut self, tid: usize, sel: &Select, aff: u8) -> Result<(), Error> {
        let chain = chain_left_to_right(sel);
        let Some(left) = chain.first().copied() else {
            return Ok(());
        };
        let ncol = self.tab(tid).map(|t| t.cols.len()).unwrap_or(0);
        let mut types: Vec<(u8, Option<String>)> = Vec::with_capacity(ncol);
        for i in 0..ncol {
            let Some(p) = left.elist.get(i).map(|it| &it.expr) else {
                types.push((aff, None));
                continue;
            };
            let mut m = 0u8;
            let mut k = 0usize;
            let mut a = self.expr_affinity(p);
            while a <= AFF_NONE && k + 1 < chain.len() {
                let e = chain.get(k).and_then(|s| s.elist.get(i)).map(|it| &it.expr);
                m |= e.map(|e| self.expr_datatype(e)).unwrap_or(0);
                k += 1;
                let e = chain.get(k).and_then(|s| s.elist.get(i)).map(|it| &it.expr);
                a = e.map(|e| self.expr_affinity(e)).unwrap_or(0);
            }
            if a <= AFF_NONE {
                a = aff;
            }
            if a >= AFF_TEXT && (k + 1 < chain.len() || k != 0) {
                for s in chain.iter().skip(k + 1) {
                    if let Some(it) = s.elist.get(i) {
                        m |= self.expr_datatype(&it.expr);
                    }
                }
                if (a == AFF_TEXT && m & 0x01 != 0) || (a >= AFF_NUMERIC && m & 0x02 != 0) {
                    a = AFF_BLOB;
                }
                if a >= AFF_NUMERIC && p.op == tk::CAST_E {
                    a = AFF_FLEXNUM;
                }
            }
            let mut ty = self.column_type(&[&left.src], p)?;
            if ty.as_deref().is_none_or(|z| affinity_type(z) != a) {
                ty = if a == AFF_NUMERIC || a == AFF_FLEXNUM {
                    Some("NUM".to_string())
                } else {
                    (1..6)
                        .find(|&j| STD_AFF.get(j) == Some(&a))
                        .and_then(|j| STD_TYPE.get(j))
                        .map(|s| (*s).to_string())
                };
            }
            types.push((a, ty));
        }
        // sqlite3ExprCollSeq of each result expression (an unknown collation is an error).
        let mut colls = Vec::with_capacity(ncol);
        for i in 0..ncol {
            colls.push(match left.elist.get(i) {
                Some(it) => self.expr_coll(&it.expr),
                None => None,
            });
        }
        if let Some(t) = self.arena.get_mut(tid) {
            for ((c, (a, ty)), coll) in t.cols.iter_mut().zip(types).zip(colls) {
                c.affinity = a;
                c.typ = ty;
                c.ectype = 0;
                if coll.is_some() {
                    c.coll = coll;
                }
            }
        }
        Ok(())
    }

    /// `sqlite3ExprCollSeq`: the collation of an expression; records "no such collation
    /// sequence" for a name the build does not have.
    fn expr_coll(&mut self, e: &Expr) -> Option<String> {
        let known = |n: &str| ["BINARY", "NOCASE", "RTRIM"].iter().any(|k| stricmp(k, n));
        let mut p = e;
        loop {
            match p.op {
                tk::COLUMN => {
                    let c = p.col?;
                    if c.icol < 0 {
                        return None;
                    }
                    let name = self
                        .tab(c.table)
                        .and_then(|t| usize::try_from(c.icol).ok().and_then(|k| t.cols.get(k)))
                        .and_then(|col| col.coll.clone())?;
                    if known(&name) {
                        return Some(name);
                    }
                    self.error(format!("no such collation sequence: {name}"));
                    return None;
                }
                tk::CAST_E | tk::UPLUS => p = p.left.as_deref()?,
                tk::VECTOR => p = p.list.as_ref()?.first()?,
                tk::COLLATE_E => {
                    if known(&p.token) {
                        return Some(p.token.clone());
                    }
                    self.error(format!("no such collation sequence: {}", p.token));
                    return None;
                }
                _ if p.has(ep::COLLATE) => {
                    if let Some(l) = p.left.as_deref().filter(|l| l.has(ep::COLLATE)) {
                        p = l;
                    } else {
                        let mut next = p.right.as_deref();
                        if let Some(list) = &p.list
                            && let Some(x) = list.iter().find(|x| x.has(ep::COLLATE))
                        {
                            next = Some(x);
                        }
                        p = next?;
                    }
                }
                _ => return None,
            }
        }
    }

    /// `sqlite3SelectCheckOnClauses`: an ON clause of an outer join (or of any join when the
    /// FROM clause has a RIGHT or FULL JOIN) may not reference a table to the right of its
    /// join, nor may some table-valued function arguments; true on error.
    fn check_on_clauses(&mut self, p: &Select, outer: &[Nc]) -> bool {
        let _ = outer;
        let mut stack: Vec<OnCtx> = vec![OnCtx::new(&p.src)];
        if let Some(w) = &p.where_ {
            self.check_on_expr_inner(w, &mut stack, false);
        }
        // Table-valued function arguments (the WHERE walk's error does not stop these).
        for (ii, it) in p.src.iter().enumerate() {
            let Some(args) = &it.func_args else { continue };
            let ijoin = if it.jointype & (jt::LTORJ | jt::RIGHT) != 0 {
                it.cursor
            } else {
                p.src
                    .iter()
                    .enumerate()
                    .skip(ii + 1)
                    .find(|(_, x)| x.jointype & jt::OUTER != 0)
                    .and_then(|(jj, _)| p.src.get(jj - 1))
                    .map(|prev| prev.cursor)
                    .unwrap_or(-1)
            };
            if ijoin >= 0 {
                if let Some(top) = stack.last_mut() {
                    top.ijoin = ijoin;
                }
                for a in args {
                    if self.check_on_expr_inner(a, &mut stack, true) {
                        break;
                    }
                }
                if let Some(top) = stack.last_mut() {
                    top.ijoin = -1;
                }
            }
        }
        self.n_err > 0
    }

    fn check_on_expr_inner(&mut self, e: &Expr, stack: &mut Vec<OnCtx>, func_arg: bool) -> bool {
        let root = stack.last().is_some_and(|t| {
            t.ijoin < 0 && (e.has(ep::OUTER_ON) || (e.has(ep::INNER_ON) && t.has_right_join))
        });
        if root {
            if let Some(top) = stack.last_mut() {
                top.ijoin = e.join_cursor;
            }
            let r = self.check_on_node(e, stack, func_arg);
            if let Some(top) = stack.last_mut() {
                top.ijoin = -1;
            }
            return r;
        }
        self.check_on_node(e, stack, func_arg)
    }

    fn check_on_node(&mut self, e: &Expr, stack: &mut Vec<OnCtx>, func_arg: bool) -> bool {
        if e.op == tk::COLUMN
            && let Some(c) = e.col
        {
            for ctx in stack.iter().rev() {
                if let Some(ii) = ctx.cursors.iter().position(|&x| x == c.cursor) {
                    if ctx.ijoin >= 0 && ctx.cursors.iter().take(ii).any(|&x| x == ctx.ijoin) {
                        self.error(format!(
                            "{} references tables to its right",
                            if func_arg {
                                "table-function argument"
                            } else {
                                "ON clause"
                            }
                        ));
                        return true;
                    }
                    break;
                }
            }
            return false;
        }
        for x in [e.left.as_deref(), e.right.as_deref()]
            .into_iter()
            .flatten()
        {
            if self.check_on_expr_inner(x, stack, func_arg) {
                return true;
            }
        }
        for x in e.list.iter().flatten() {
            if self.check_on_expr_inner(x, stack, func_arg) {
                return true;
            }
        }
        if let Some(s) = &e.select {
            let mut cur = Some(&**s);
            while let Some(q) = cur {
                let nested = !q.src.is_empty();
                if nested {
                    stack.push(OnCtx::new(&q.src));
                }
                let mut exprs: Vec<&Expr> = q.elist.iter().map(|i| &i.expr).collect();
                exprs.extend(q.where_.iter());
                exprs.extend(q.group_by.iter().flatten().map(|i| &i.expr));
                exprs.extend(q.having.iter());
                exprs.extend(q.order_by.iter().flatten().map(|i| &i.expr));
                exprs.extend(q.limit.iter());
                exprs.extend(q.offset.iter());
                for x in exprs {
                    if self.check_on_expr_inner(x, stack, func_arg) {
                        return true;
                    }
                }
                if nested {
                    stack.pop();
                }
                cur = q.prior.as_deref();
            }
        }
        false
    }

    /// `sqlite3ExprAffinity`.
    fn expr_affinity(&self, e: &Expr) -> u8 {
        match e.op {
            tk::COLUMN => match e.col {
                Some(c) if c.icol < 0 => AFF_INTEGER,
                Some(c) => self
                    .tab(c.table)
                    .and_then(|t| usize::try_from(c.icol).ok().and_then(|k| t.cols.get(k)))
                    .map(|col| col.affinity)
                    .unwrap_or(0),
                None => 0,
            },
            tk::SELECT_E => e
                .select
                .as_ref()
                .and_then(|s| s.elist.first())
                .map(|it| self.expr_affinity(&it.expr))
                .unwrap_or(0),
            tk::CAST_E => affinity_type(&e.token),
            tk::VECTOR => e
                .list
                .as_ref()
                .and_then(|l| l.first())
                .map(|x| self.expr_affinity(x))
                .unwrap_or(0),
            tk::FUNCTION if e.aff == AFF_DEFER => e
                .list
                .as_ref()
                .and_then(|l| l.first())
                .map(|x| self.expr_affinity(x))
                .unwrap_or(0),
            tk::COLLATE_E => e
                .left
                .as_deref()
                .map(|x| self.expr_affinity(x))
                .unwrap_or(0),
            _ => e.aff,
        }
    }

    /// `sqlite3ExprDataType`.
    fn expr_datatype(&self, e: &Expr) -> u8 {
        let mut x = e;
        loop {
            match x.op {
                tk::COLLATE_E | tk::UPLUS => match x.left.as_deref() {
                    Some(l) => x = l,
                    None => return 0x01,
                },
                tk::NULL => return 0,
                tk::STRING => return 0x02,
                tk::BLOB => return 0x04,
                tk::CONCAT => return 0x06,
                tk::VARIABLE | tk::AGG_FUNCTION | tk::FUNCTION => return 0x07,
                tk::COLUMN | tk::SELECT_E | tk::CAST_E | tk::VECTOR => {
                    let a = self.expr_affinity(x);
                    return if a >= AFF_NUMERIC {
                        0x05
                    } else if a == AFF_TEXT {
                        0x06
                    } else {
                        0x07
                    };
                }
                tk::CASE_E => {
                    let mut r = 0;
                    let list = x.list.as_deref().unwrap_or_default();
                    let mut i = 1;
                    while let Some(v) = list.get(i) {
                        r |= self.expr_datatype(v);
                        i += 2;
                    }
                    if list.len() % 2 == 1
                        && let Some(last) = list.last()
                    {
                        r |= self.expr_datatype(last);
                    }
                    return r;
                }
                _ => return 0x01,
            }
        }
    }

    /// `columnTypeImpl`: the declared type of a column reference or scalar subquery.
    /// `chain` holds the FROM lists of the name contexts, innermost first.
    fn column_type(&self, chain: &[&[SrcItem]], e: &Expr) -> Result<Option<String>, Error> {
        match e.op {
            tk::COLUMN => {
                let Some(c) = e.col else { return Ok(None) };
                for src in chain {
                    if let Some(it) = src
                        .iter()
                        .find(|it| it.cursor == c.cursor && it.tab.is_some())
                    {
                        if let Some(sub) = it.subquery.as_deref()
                            && !it.is_recursive
                        {
                            if c.icol < 0 {
                                return Ok(None);
                            }
                            let Some(x) =
                                usize::try_from(c.icol).ok().and_then(|k| sub.elist.get(k))
                            else {
                                return Ok(None);
                            };
                            let mut inner: Vec<&[SrcItem]> = vec![&sub.src];
                            inner.extend_from_slice(chain);
                            return self.column_type(&inner, &x.expr);
                        }
                        let Some(t) = it.tab.and_then(|id| self.tab(id)) else {
                            return Ok(None);
                        };
                        if c.icol < 0 {
                            return Ok(Some("INTEGER".into()));
                        }
                        return Ok(usize::try_from(c.icol)
                            .ok()
                            .and_then(|k| t.cols.get(k))
                            .and_then(Column::decltype));
                    }
                }
                Ok(None)
            }
            tk::SELECT_E => {
                let Some(s) = e.select.as_deref() else {
                    return Ok(None);
                };
                let Some(first) = s.elist.first() else {
                    return Ok(None);
                };
                let mut inner: Vec<&[SrcItem]> = vec![&s.src];
                inner.extend_from_slice(chain);
                self.column_type(&inner, &first.expr)
            }
            _ => Ok(None),
        }
    }
}

fn bump(ncs: &mut [Nc]) {
    if let Some(nc) = ncs.last_mut() {
        nc.n_err += 1;
    }
}

/// The cursors an aggregate's arguments reference (`sqlite3ReferencesSrcList`): column
/// references anywhere in the arguments, except to FROM terms of subqueries inside them.
fn agg_refs(e: &Expr) -> Vec<i32> {
    fn walk_sel(s: &Select, refs: &mut Vec<i32>, excl: &mut Vec<i32>) {
        let mut cur = Some(s);
        while let Some(p) = cur {
            for it in &p.src {
                excl.push(it.cursor);
                if let Some(sq) = &it.subquery {
                    walk_sel(sq, refs, excl);
                }
                if let Some(on) = &it.on {
                    walk(on, refs, excl);
                }
            }
            for it in &p.elist {
                walk(&it.expr, refs, excl);
            }
            for x in [&p.where_, &p.having].into_iter().flatten() {
                walk(x, refs, excl);
            }
            for it in p.group_by.iter().flatten() {
                walk(&it.expr, refs, excl);
            }
            cur = p.prior.as_deref();
        }
    }
    fn walk(e: &Expr, refs: &mut Vec<i32>, excl: &mut Vec<i32>) {
        if let Some(c) = e.col {
            refs.push(c.cursor);
        }
        if let Some(s) = &e.select {
            walk_sel(s, refs, excl);
        }
        for x in [&e.left, &e.right].into_iter().flatten() {
            walk(x, refs, excl);
        }
        for x in e.list.iter().flatten() {
            walk(x, refs, excl);
        }
    }
    let (mut refs, mut excl) = (Vec::new(), Vec::new());
    for a in e.list.iter().flatten() {
        walk(a, &mut refs, &mut excl);
    }
    for o in e.agg_order.iter().flatten() {
        walk(&o.expr, &mut refs, &mut excl);
    }
    if let Some(f) = e.win.as_ref().and_then(|w| w.filter.as_deref()) {
        walk(f, &mut refs, &mut excl);
    }
    refs.retain(|c| !excl.contains(c));
    refs
}

fn skip_collate(mut e: &Expr) -> &Expr {
    while e.op == tk::COLLATE_E {
        match &e.left {
            Some(l) => e = l,
            None => break,
        }
    }
    e
}

/// The expression `depth` COLLATE levels below `e`.
fn descend(e: &mut Expr, depth: usize) -> Option<&mut Expr> {
    if depth == 0 {
        return Some(e);
    }
    descend(e.left.as_deref_mut()?, depth - 1)
}

fn collate_depth(mut e: &Expr) -> usize {
    let mut d = 0;
    while e.op == tk::COLLATE_E {
        match &e.left {
            Some(l) => {
                e = l;
                d += 1;
            }
            None => break,
        }
    }
    d
}

/// `isValidSchemaTableName` for the main schema table.
fn valid_schema_table_name(z: &str) -> bool {
    stricmp(z, "sqlite_schema")
}

/// `sqlite3SelectOpName`.
fn op_name(op: u8) -> &'static str {
    match op {
        tk::ALL => "UNION ALL",
        tk::INTERSECT => "INTERSECT",
        tk::EXCEPT => "EXCEPT",
        _ => "UNION",
    }
}

/// `resolveAsName`: an ORDER BY term that is a bare name matching an AS name.
fn resolve_as_name(list: &[Item], e: &Expr) -> Option<u16> {
    if e.op != tk::ID {
        return None;
    }
    list.iter()
        .position(|it| {
            it.ename_kind == ENAME_NAME && it.ename.as_deref().is_some_and(|n| stricmp(n, &e.token))
        })
        .and_then(|i| u16::try_from(i + 1).ok())
}

/// `resolveAlias`: replace `e` by a copy of the result expression (keeping its COLLATE).
fn resolve_alias(e: &mut Expr, orig: &Expr) {
    let mut dup = orig.clone();
    if e.op == tk::COLLATE_E {
        let mut c = Expr::unary(tk::COLLATE_E, dup);
        c.token = e.token.clone();
        dup = c;
    }
    *e = dup;
}

/// A structural `sqlite3ExprCompare(...) == 0` for resolved expressions.
fn expr_compare(a: &Expr, b: &Expr) -> u8 {
    if a.op != b.op {
        return 2;
    }
    if a.op == tk::COLUMN {
        return if a.col.map(|c| (c.cursor, c.icol)) == b.col.map(|c| (c.cursor, c.icol)) {
            0
        } else {
            2
        };
    }
    let tok_eq = if matches!(a.op, tk::FUNCTION | tk::AGG_FUNCTION | tk::COLLATE_E) {
        stricmp(&a.token, &b.token)
    } else {
        a.token == b.token
    };
    if !tok_eq
        || a.flags & ep::DISTINCT != b.flags & ep::DISTINCT
        || a.win.is_some()
        || b.win.is_some()
    {
        return 2;
    }
    if a.select.is_some() || b.select.is_some() {
        return 2;
    }
    for (x, y) in [(&a.left, &b.left), (&a.right, &b.right)] {
        match (x, y) {
            (Some(x), Some(y)) if expr_compare(x, y) == 0 => {}
            (None, None) => {}
            _ => return 2,
        }
    }
    let (la, lb) = (
        a.list.as_deref().unwrap_or_default(),
        b.list.as_deref().unwrap_or_default(),
    );
    if la.len() != lb.len() || la.iter().zip(lb).any(|(x, y)| expr_compare(x, y) != 0) {
        return 2;
    }
    0
}

/// `sqlite3ExprCompare(0, a, b, iTab)`: 0 identical, 1 identical except for COLLATE, 2
/// different.
fn expr_compare_full(a: Option<&Expr>, b: Option<&Expr>, itab: i32) -> u8 {
    let (a, b) = match (a, b) {
        (None, None) => return 0,
        (Some(a), Some(b)) => (a, b),
        _ => return 2,
    };
    if (a.flags | b.flags) & ep::INT_VALUE != 0 {
        return if a.flags & b.flags & ep::INT_VALUE != 0 && a.ival == b.ival {
            0
        } else {
            2
        };
    }
    if a.op != b.op || a.op == tk::RAISE_E {
        if a.op == tk::COLLATE_E && expr_compare_full(a.left.as_deref(), Some(b), itab) < 2 {
            return 1;
        }
        if b.op == tk::COLLATE_E && expr_compare_full(Some(a), b.left.as_deref(), itab) < 2 {
            return 1;
        }
        return 2;
    }
    match a.op {
        tk::FUNCTION | tk::AGG_FUNCTION => {
            if !stricmp(&a.token, &b.token) {
                return 2;
            }
            if a.has(ep::WIN_FUNC) != b.has(ep::WIN_FUNC) {
                return 2;
            }
            if a.has(ep::WIN_FUNC) && window_compare(a.win.as_deref(), b.win.as_deref()) != 0 {
                return 2;
            }
        }
        tk::NULL => return 0,
        tk::COLLATE_E => {
            if !stricmp(&a.token, &b.token) {
                return 2;
            }
        }
        tk::COLUMN => {}
        _ => {
            if a.token != b.token {
                return 2;
            }
        }
    }
    if a.flags & ep::DISTINCT != b.flags & ep::DISTINCT {
        return 2;
    }
    if a.select.is_some() || b.select.is_some() {
        return 2;
    }
    if expr_compare_full(a.left.as_deref(), b.left.as_deref(), itab) != 0
        || expr_compare_full(a.right.as_deref(), b.right.as_deref(), itab) != 0
    {
        return 2;
    }
    // The ORDER BY of an aggregate (pLeft = TK_ORDER in SQLite).
    match (&a.agg_order, &b.agg_order) {
        (None, None) => {}
        (Some(x), Some(y)) => {
            if sort_list_compare(x, y, itab) != 0 {
                return 2;
            }
        }
        _ => return 2,
    }
    if expr_list_compare(a.list.as_deref(), b.list.as_deref(), itab) != 0 {
        return 2;
    }
    if a.op != tk::STRING && a.op != tk::TRUEFALSE {
        let (ca, cb) = (
            a.col.map(|c| (c.cursor, c.icol)),
            b.col.map(|c| (c.cursor, c.icol)),
        );
        if ca.map(|c| c.1).unwrap_or(0) != cb.map(|c| c.1).unwrap_or(0) {
            return 2;
        }
        if a.op2 != b.op2 && a.op == tk::TRUTH {
            return 2;
        }
        let (ta, tb) = (ca.map(|c| c.0).unwrap_or(0), cb.map(|c| c.0).unwrap_or(0));
        if a.op != tk::IN_E && ta != tb && ta != itab {
            return 2;
        }
    }
    0
}

/// `sqlite3ExprListCompare`.
fn expr_list_compare(a: Option<&[Expr]>, b: Option<&[Expr]>, itab: i32) -> u8 {
    match (a, b) {
        (None, None) => 0,
        (Some(a), Some(b)) if a.len() == b.len() => {
            for (x, y) in a.iter().zip(b) {
                let r = expr_compare_full(Some(x), Some(y), itab);
                if r != 0 {
                    return r;
                }
            }
            0
        }
        _ => 1,
    }
}

/// `sqlite3ExprListCompare` of ORDER BY lists (the sort flags must agree too).
fn sort_list_compare(a: &[SortItem], b: &[SortItem], itab: i32) -> u8 {
    if a.len() != b.len() {
        return 1;
    }
    for (x, y) in a.iter().zip(b) {
        if x.desc != y.desc || x.bignull != y.bignull {
            return 1;
        }
        let r = expr_compare_full(Some(&x.expr), Some(&y.expr), itab);
        if r != 0 {
            return r;
        }
    }
    0
}

/// `sqlite3WindowCompare(bFilter = 1)`. Only FILTER clauses reach it here (a window function
/// in a compound ORDER BY term is a misuse error first); other windows compare different.
fn window_compare(a: Option<&Window>, b: Option<&Window>) -> u8 {
    let (Some(a), Some(b)) = (a, b) else {
        return 1;
    };
    if a.frame_type != tk::FILTER || b.frame_type != tk::FILTER {
        return 1;
    }
    expr_compare_full(a.filter.as_deref(), b.filter.as_deref(), -1)
}

/// `sqlite3ExprAnd` (the constant-false shortcut never applies to join terms).
fn expr_and(left: Option<Expr>, right: Expr) -> Expr {
    match left {
        None => right,
        Some(l) => Expr::binary(tk::AND, l, right),
    }
}

/// `sqlite3CreateColumnExpr`.
/// `CheckOnCtx`: one FROM clause of the ON-clause check.
struct OnCtx {
    cursors: Vec<i32>,
    /// The cursor of the right-hand table of the join whose ON clause is being walked.
    ijoin: i32,
    has_right_join: bool,
}

impl OnCtx {
    fn new(src: &[SrcItem]) -> Self {
        OnCtx {
            cursors: src.iter().map(|i| i.cursor).collect(),
            ijoin: -1,
            has_right_join: src.first().is_some_and(|f| f.jointype & jt::LTORJ != 0),
        }
    }
}

/// `extendFJMatch`: a column of one table of a FULL JOIN ... USING match.
fn fj_column((cursor, icol, table): (i32, i32, usize)) -> Expr {
    let mut e = Expr::new(tk::COLUMN, "");
    e.col = Some(ColRef {
        cursor,
        icol,
        table,
    });
    e
}

fn column_expr(it: &SrcItem, icol: usize, cx: &Ctx) -> Expr {
    let table = it.tab.unwrap_or(0);
    let ipk = cx.tab(table).map(|t| t.ipkey).unwrap_or(-1);
    let i = i32::try_from(icol).unwrap_or(-1);
    let mut e = Expr::new(tk::COLUMN, "");
    e.col = Some(ColRef {
        cursor: it.cursor,
        icol: if i == ipk { -1 } else { i },
        table,
    });
    e
}

/// The SELECT `k` steps to the left of `s` in a compound.
fn nth_prior(s: &mut Select, k: usize) -> Option<&mut Select> {
    if k == 0 {
        return Some(s);
    }
    nth_prior(s.prior.as_deref_mut()?, k - 1)
}

fn leftmost(s: &Select) -> &Select {
    let mut p = s;
    while let Some(q) = p.prior.as_deref() {
        p = q;
    }
    p
}

fn chain_left_to_right(s: &Select) -> Vec<&Select> {
    let mut v = Vec::new();
    let mut cur = Some(s);
    while let Some(p) = cur {
        v.push(p);
        cur = p.prior.as_deref();
    }
    v.reverse();
    v
}

/// The declared columns of the eponymous `json_each` / `json_tree` virtual tables.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinals() {
        assert_eq!(ordinal(1), "1st");
        assert_eq!(ordinal(2), "2nd");
        assert_eq!(ordinal(3), "3rd");
        assert_eq!(ordinal(4), "4th");
        assert_eq!(ordinal(11), "11th");
        assert_eq!(ordinal(12), "12th");
        assert_eq!(ordinal(21), "21st");
        assert_eq!(ordinal(10), "10th");
    }
}
