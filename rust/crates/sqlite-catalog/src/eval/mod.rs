//! A read-only evaluator of resolved SELECT statements, used where a module constructor runs
//! a query over something that is not a plain table: FTS5's `sqlite3Fts5ConfigLoad` runs
//! `SELECT k, v FROM '<db>'.'<table>_config'`, and `%_config` may have been replaced by a
//! view or a virtual table (ADR-029 point 2).
//!
//! The statement is resolved by [`crate::resolve`] (the same name resolution that computes
//! view columns), then evaluated here over the table b-trees: FROM (tables, views, subqueries,
//! CTEs incl. recursive ones, joins of every kind), WHERE, GROUP BY / HAVING with SQLite's
//! bare-column rules, aggregates, window functions, DISTINCT, compounds, ORDER BY, LIMIT /
//! OFFSET, scalar/EXISTS/IN subqueries, SQLite's value semantics ([`value`]) and the
//! functions of the Go build ([`func`]).
//!
//! SQLite runs the statement through its query planner, which may visit rows in another order
//! than the plain nested loops here (an index, an automatic index, a reordered join). The
//! order only matters to the caller when rows disagree (FTS5 keeps the last `version` row); the
//! evaluator therefore tracks whether the order (and the rows chosen by LIMIT, scalar
//! subqueries, bare columns and order-sensitive aggregates) is the one SQLite must produce;
//! where it is not, the plain scan order stands (ADR-031 point 3, approved deviation).

pub mod date;
mod flatten;
pub mod fp;
pub mod fts3aux;
pub mod fts5vocab;
pub mod func;
pub mod json;
pub mod localtime;
pub mod value;

use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;

use crate::Error;
use crate::ast::{Expr, Select, SortItem, SrcItem, Window, ep, jt, sf};
use crate::file::Value;
use crate::schema::{AFF_INTEGER, Column, Schema, TabKind, Table, affinity_type};
use crate::token::tk;
use value::{Coll, V, compare_affinity, compare_with_affinity, mem_compare};

/// `SQLITE_AFF_DEFER` (resolve.rs).
const AFF_DEFER: u8 = 0x58;

/// What the evaluator reads: the schema and ordinary tables' rows.
pub trait Source {
    fn schema(&self) -> &Schema;
    /// All rows of an ordinary table (rowid, values in column order).
    fn table_rows(&self, t: &Table) -> Result<Vec<(i64, Vec<Value>)>, Error>;
    /// The rows of a SELECT statement a module runs on this connection (fts4/fts5 tables
    /// read their `content=` table this way); `Err(Error::Sqlite)` when it fails.
    fn query_sql(&self, sql: &str) -> Result<Vec<Vec<Value>>, Error>;
    /// The rows of `PRAGMA [schema.]name[=arg]` (the pragma table-valued functions).
    fn pragma_rows(
        &self,
        schema: Option<&str>,
        name: &str,
        arg: Option<&str>,
    ) -> Result<Vec<Vec<Value>>, Error>;
    /// `sqlite3VtabCallConnect` of a virtual table: its columns, or why it failed.
    fn vtab_columns(&self, t: &Table) -> Result<Vec<Column>, Error>;
}

/// A runtime error of the statement (`sqlite3_step` fails; the caller only needs to know that
/// it failed).
fn runtime(msg: impl Into<String>) -> Error {
    Error::Sqlite(msg.into())
}

/// A broken invariant of the evaluator (the resolver guarantees these cases never reach it).
fn internal(why: impl Into<String>) -> Error {
    Error::Internal(format!("query evaluation: {}", why.into()))
}

/// One table cursor's current row.
#[derive(Debug, Clone)]
struct Frame {
    cursor: i32,
    rowid: i64,
    /// None: the NULL row of an outer join.
    vals: Option<Rc<Vec<V>>>,
}

/// The rows of one aggregate group.
struct Group {
    rows: Vec<Vec<Frame>>,
    /// The row bare columns read.
    rep: Vec<Frame>,
}

/// Evaluation context of one expression.
#[derive(Default)]
struct Cx {
    frames: Vec<Frame>,
    group: Option<Rc<Group>>,
    /// Precomputed window function values of the current output row.
    win: Option<Rc<HashMap<usize, V>>>,
}

impl Cx {
    fn with_frames(&self, extra: &[Frame]) -> Cx {
        let mut frames = self.frames.clone();
        frames.extend_from_slice(extra);
        Cx {
            frames,
            group: None,
            win: None,
        }
    }
}

/// A result set and whether its order is certain.
#[derive(Debug, Clone)]
pub struct Rows {
    pub rows: Vec<Vec<V>>,
    pub ordered: bool,
}

/// A recursive CTE's ORDER BY: the result columns it sorts by and their (collation, DESC,
/// NULLS FIRST).
type QueueOrder = (Vec<usize>, Vec<(Coll, bool, bool)>);

/// The truth of `x >= a` and `x <= b` of a BETWEEN.
type BetweenParts = (Option<bool>, Option<bool>);

/// One row of a FROM item.
type SrcRow = (i64, Rc<Vec<V>>);

pub struct Engine<'a> {
    src: &'a dyn Source,
    arena: &'a [Table],
    /// Why the result may not be SQLite's (set by order-sensitive operations on rows whose
    /// order is not certain).
    uncertain: RefCell<Option<String>>,
    table_cache: RefCell<HashMap<String, Rc<Vec<SrcRow>>>>,
    /// Values produced so far (a guard against runaway recursive CTEs).
    budget: Cell<u64>,
    rng: Cell<u64>,
    /// Bindings of recursive CTE cursors to the current queue row.
    recursive: RefCell<HashMap<i32, Vec<SrcRow>>>,
    /// A cap on the rows of the recursive CTE read through this cursor.
    cte_cap: Cell<Option<(i32, usize)>>,
    /// The capped CTE had more rows.
    cte_truncated: Cell<bool>,
    /// The next SELECT evaluated drops its ORDER BY.
    skip_order: Cell<bool>,
    /// `sqlite3StmtCurrentTime`: the julian day times 86400000 of `'now'`, read once.
    now: Cell<Option<i64>>,
    /// Whether the SELECT being evaluated owns its ORDER BY / LIMIT (is not an arm of a
    /// compound).
    own_order_now: Cell<bool>,
    /// The LIMIT of a FROM subquery the query flattener merged into the SELECT being
    /// evaluated: applied after that SELECT's ORDER BY.
    pending_limit: RefCell<Option<Expr>>,
    /// The subtype of the value the last expression produced (`sqlite3_value_subtype`:
    /// JSON functions mark their text results with `JSON_SUBTYPE`).
    subtype: Cell<u8>,
    /// Which FROM subqueries SQLite's flattener merges into their parent (computed when the
    /// statement starts; see `flatten.rs`).
    plan: RefCell<Option<flatten::Plan>>,
    /// SELECTs whose projected rows carry the subtypes of their result columns after the
    /// columns (one slot per column).
    want: RefCell<HashMap<flatten::SelPtr, Want>>,
    /// Cursors whose rows carry subtypes, and where.
    st_slots: RefCell<HashMap<i32, Slot>>,
    /// SELECTs evaluated without their LIMIT (applied by the parent after its ORDER BY).
    no_limit: RefCell<std::collections::HashSet<flatten::SelPtr>>,
    /// Scalar and EXISTS subqueries without a LIMIT of their own: `sqlite3CodeSubselect`
    /// gives them `LIMIT 1`.
    limit_one: RefCell<std::collections::HashSet<flatten::SelPtr>>,
}

/// Which result columns of a SELECT pass their subtype on.
#[derive(Clone)]
enum Want {
    /// A flattened FROM subquery: bare columns only (`substExpr`), and in an arm of a
    /// compound only when the column's collation is the leftmost arm's (otherwise a soft
    /// COLLATE is added). Holds the leftmost arm's collations.
    Bare(Vec<Option<String>>),
    /// A scalar subquery (`SRT_Mem`): the first column's subtype as computed.
    Any,
}

/// Where the rows of a cursor hold subtypes.
#[derive(Clone, Copy)]
enum Slot {
    /// json_each / json_tree: the `value` column's at [`json::EACH_SUBTYPE_SLOT`].
    Each,
    /// A flattened FROM subquery: column i's at `n + i`.
    After(usize),
}

/// The state of `rtreecheck()` (`RtreeCheck`).
struct RCheck {
    nodes: Rc<Vec<SrcRow>>,
    rowids: Option<Rc<Vec<SrcRow>>>,
    parents: Option<Rc<Vec<SrcRow>>>,
    n_dim: usize,
    b_int: bool,
    report: Vec<String>,
    n_err: usize,
    n_leaf: i64,
    n_nonleaf: i64,
}

impl RCheck {
    fn msg(&mut self, m: String) {
        if self.n_err < 100 {
            self.report.push(m);
        }
        self.n_err += 1;
    }

    fn less(&self, a: [u8; 4], b: [u8; 4]) -> bool {
        if self.b_int {
            i32::from_be_bytes(a) < i32::from_be_bytes(b)
        } else {
            f32::from_be_bytes(a) < f32::from_be_bytes(b)
        }
    }

    /// `rtreeCheckMapping`.
    fn mapping(&mut self, leaf: bool, key: i64, val: i64) -> Result<(), Error> {
        let (rows, name) = if leaf {
            (&self.rowids, "%_rowid")
        } else {
            (&self.parents, "%_parent")
        };
        let Some(rows) = rows else {
            return Err(runtime("SQL logic error"));
        };
        let found = rows
            .iter()
            .find(|(id, _)| *id == key)
            .map(|(_, v)| v.get(1).map(V::as_int).unwrap_or(0));
        match found {
            None => self.msg(format!(
                "Mapping ({key} -> {val}) missing from {name} table"
            )),
            Some(ii) if ii != val => self.msg(format!(
                "Found ({key} -> {ii}) in {name} table, expected ({key} -> {val})"
            )),
            Some(_) => {}
        }
        Ok(())
    }

    /// `rtreeCheckNode`.
    fn node(&mut self, depth_in: i64, parent: Option<&[u8]>, id: i64) -> Result<(), Error> {
        let Some(data) = self
            .nodes
            .iter()
            .find(|(n, _)| *n == id)
            .map(|(_, r)| r.get(1).map(V::as_bytes).unwrap_or_default())
        else {
            self.msg(format!("Node {id} missing from database"));
            return Ok(());
        };
        if data.len() < 4 {
            self.msg(format!("Node {id} is too small ({} bytes)", data.len()));
            return Ok(());
        }
        let mut depth = depth_in;
        if parent.is_none() {
            depth = i64::from(u16::from_be_bytes([
                data.first().copied().unwrap_or(0),
                data.get(1).copied().unwrap_or(0),
            ]));
            if depth > 40 {
                self.msg(format!("Rtree depth out of range ({depth})"));
                return Ok(());
            }
        }
        let n_cell = usize::from(u16::from_be_bytes([
            data.get(2).copied().unwrap_or(0),
            data.get(3).copied().unwrap_or(0),
        ]));
        let per = 8 + self.n_dim * 8;
        if 4 + n_cell * per > data.len() {
            self.msg(format!(
                "Node {id} is too small for cell count of {n_cell} ({} bytes)",
                data.len()
            ));
            return Ok(());
        }
        let coord = |b: &[u8], k: usize| -> [u8; 4] {
            let mut x = [0u8; 4];
            x.copy_from_slice(b.get(k..k + 4).unwrap_or(&[0; 4]));
            x
        };
        for i in 0..n_cell {
            let off = 4 + i * per;
            let cell = data.get(off..off + per).unwrap_or_default();
            let mut rb = [0u8; 8];
            rb.copy_from_slice(cell.get(..8).unwrap_or(&[0; 8]));
            let val = i64::from_be_bytes(rb);
            let coords = cell.get(8..).unwrap_or_default();
            for d in 0..self.n_dim {
                let c1 = coord(coords, 8 * d);
                let c2 = coord(coords, 8 * d + 4);
                if self.less(c2, c1) {
                    self.msg(format!("Dimension {d} of cell {i} on node {id} is corrupt"));
                }
                if let Some(p) = parent {
                    let p1 = coord(p, 8 * d);
                    let p2 = coord(p, 8 * d + 4);
                    if self.less(c1, p1) || self.less(p2, c2) {
                        self.msg(format!(
                            "Dimension {d} of cell {i} on node {id} is corrupt relative to parent"
                        ));
                    }
                }
            }
            if depth > 0 {
                self.mapping(false, val, id)?;
                self.node(depth - 1, Some(coords), val)?;
                self.n_nonleaf += 1;
            } else {
                self.mapping(true, val, id)?;
                self.n_leaf += 1;
            }
        }
        Ok(())
    }
}

/// The values the evaluator materializes before it reports `out of memory` (SQLite streams
/// rows; this reader keeps them, so an endless or enormous statement stops here).
const BUDGET: u64 = 400_000_000;

impl<'a> Engine<'a> {
    pub fn new(src: &'a dyn Source, arena: &'a [Table]) -> Engine<'a> {
        Engine {
            src,
            arena,
            uncertain: RefCell::new(None),
            table_cache: RefCell::new(HashMap::new()),
            budget: Cell::new(0),
            rng: Cell::new(0x2545_f491_4f6c_dd1d),
            recursive: RefCell::new(HashMap::new()),
            cte_cap: Cell::new(None),
            cte_truncated: Cell::new(false),
            skip_order: Cell::new(false),
            now: Cell::new(None),
            own_order_now: Cell::new(true),
            pending_limit: RefCell::new(None),
            subtype: Cell::new(0),
            plan: RefCell::new(None),
            want: RefCell::new(HashMap::new()),
            st_slots: RefCell::new(HashMap::new()),
            no_limit: RefCell::new(std::collections::HashSet::new()),
            limit_one: RefCell::new(std::collections::HashSet::new()),
        }
    }

    /// `sqlite3StmtCurrentTime` (`unixCurrentTimeInt64`: milliseconds, as a julian day
    /// times 86400000), the same for the whole evaluation.
    pub(crate) fn current_time_ms(&self) -> i64 {
        if let Some(t) = self.now.get() {
            return t;
        }
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let t = 210_866_760_000_000i64.saturating_add(ms);
        self.now.set(Some(t));
        t
    }

    /// Why the result might differ from SQLite's, if it might.
    pub fn uncertainty(&self) -> Option<String> {
        self.uncertain.borrow().clone()
    }

    fn mark_uncertain(&self, why: &str) {
        let mut u = self.uncertain.borrow_mut();
        if u.is_none() {
            *u = Some(why.to_string());
        }
    }

    fn spend(&self, n: u64) -> Result<(), Error> {
        let b = self.budget.get().saturating_add(n);
        self.budget.set(b);
        if b > BUDGET {
            // SQLite would keep allocating until malloc fails.
            return Err(runtime("out of memory"));
        }
        Ok(())
    }

    pub(crate) fn next_random(&self) -> i64 {
        // xorshift64*: deterministic (SQLite's PRNG is seeded from the OS; RULES: no
        // reproduction of nondeterminism).
        let mut x = self.rng.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng.set(x);
        x.wrapping_mul(0x2545_f491_4f6c_dd1d) as i64
    }

    fn tab(&self, id: usize) -> Option<&Table> {
        self.arena.get(id)
    }

    // ------------------------------------------------------------------ SELECT

    /// A full scan of a virtual table (`SELECT * FROM vtab`, hidden columns included).
    pub fn scan(&self, t: &Table) -> Result<Rows, Error> {
        let TabKind::Virtual { module, args } = &t.kind else {
            return Err(internal("a scan of a table that is not virtual"));
        };
        let rows = self.vtab_rows(t, module, args)?;
        Ok(Rows {
            rows: rows.into_iter().map(|(_, r)| (*r).clone()).collect(),
            ordered: true,
        })
    }

    /// Evaluate a (possibly compound) SELECT.
    pub fn select(&self, s: &Select) -> Result<Rows, Error> {
        if self.plan.borrow().is_none() {
            let plan = self.flatten_plan(s);
            *self.plan.borrow_mut() = Some(plan);
        }
        if let Some(e) = self.plan.borrow().as_ref().and_then(|p| p.error.clone()) {
            return Err(runtime(e));
        }
        self.select_in(s, &Cx::default())
    }

    /// Whether SQLite's flattener merges this FROM subquery into its parent.
    fn is_flattened(&self, s: &Select) -> bool {
        self.plan
            .borrow()
            .as_ref()
            .is_some_and(|p| p.flattened.contains(&flatten::ptr(s)))
    }

    /// Ask the projection of `s` (each arm of a compound) for the subtypes of its result
    /// columns.
    fn want_subtypes(&self, s: &Select, any: bool) {
        let arms = flatten::arms(s);
        let left: Vec<Option<String>> = arms
            .first()
            .map(|a| a.elist.iter().map(|it| self.expr_coll(&it.expr)).collect())
            .unwrap_or_default();
        let mut w = self.want.borrow_mut();
        for a in arms {
            w.insert(
                flatten::ptr(a),
                if any {
                    Want::Any
                } else {
                    Want::Bare(left.clone())
                },
            );
        }
    }

    fn select_in(&self, s: &Select, outer: &Cx) -> Result<Rows, Error> {
        let skip_order = self.skip_order.replace(false);
        if s.prior.is_none() {
            self.skip_order.set(skip_order);
            return self.select_core(s, outer, true);
        }
        if s.flags & sf::RECURSIVE != 0 || chain_has_recursive(s) {
            return Err(internal("a recursive SELECT outside its CTE"));
        }
        // Left to right through the compound chain.
        let mut chain: Vec<&Select> = Vec::new();
        let mut p = Some(s);
        while let Some(x) = p {
            chain.push(x);
            p = x.prior.as_deref();
        }
        chain.reverse();
        let ncol = chain.first().map(|x| x.elist.len()).unwrap_or(0);
        let colls = self.compound_colls(s, ncol);
        // unionWithLimitOne: a UNION with `LIMIT 1` (no OFFSET, no ORDER BY) runs its arms one
        // after the other like UNION ALL, down the chain while the operators are UNION or
        // UNION ALL (each prior compound inherits the LIMIT).
        let limit_is_one = match &s.limit {
            Some(l) => is_int_one(l),
            None => self.limit_one.borrow().contains(&flatten::ptr(s)),
        };
        let mut plain_from = chain.len();
        if s.op == tk::UNION && s.order_by.is_none() && s.offset.is_none() && limit_is_one {
            while plain_from > 1
                && chain
                    .get(plain_from - 1)
                    .is_some_and(|p| p.op == tk::UNION || p.op == tk::ALL)
            {
                plain_from -= 1;
            }
        }
        let mut acc: Option<Rows> = None;
        for (k, part) in chain.iter().enumerate() {
            let r = self.select_core(part, outer, false)?;
            let op = if k >= plain_from { tk::ALL } else { part.op };
            acc = Some(match acc {
                None => r,
                Some(left) => self.combine(op, left, r, &colls)?,
            });
        }
        let mut rows = acc.unwrap_or(Rows {
            rows: Vec::new(),
            ordered: true,
        });
        // ORDER BY / LIMIT of the compound (held by the rightmost SELECT).
        if let Some(ob) = s.order_by.as_ref().filter(|_| !skip_order) {
            let mut keyed: Vec<(Vec<V>, Vec<V>)> = Vec::new();
            for r in rows.rows {
                let mut k = Vec::new();
                for t in ob {
                    let i = usize::from(t.order_by_col).saturating_sub(1);
                    k.push(r.get(i).cloned().unwrap_or(V::Null));
                }
                keyed.push((k, r));
            }
            let specs: Vec<(Coll, bool, bool)> = ob
                .iter()
                .map(|t| {
                    let i = usize::from(t.order_by_col).saturating_sub(1);
                    let c = match self.explicit_coll(&t.expr) {
                        Some(c) => c,
                        None => colls.get(i).copied().unwrap_or(Coll::Binary),
                    };
                    (c, t.desc, nulls_first(t))
                })
                .collect();
            rows.rows = self.sort_keyed(keyed, &specs, &mut rows.ordered);
        }
        self.apply_limit(s, outer, &mut rows)?;
        Ok(rows)
    }

    /// `multiSelectCollSeq` for every column: the leftmost SELECT with a collation wins.
    fn compound_colls(&self, s: &Select, ncol: usize) -> Vec<Coll> {
        let mut chain: Vec<&Select> = Vec::new();
        let mut p = Some(s);
        while let Some(x) = p {
            chain.push(x);
            p = x.prior.as_deref();
        }
        chain.reverse();
        (0..ncol)
            .map(|i| {
                for part in &chain {
                    if let Some(it) = part.elist.get(i)
                        && let Some(name) = self.expr_coll(&it.expr)
                    {
                        return Coll::from_name(Some(&name));
                    }
                }
                Coll::Binary
            })
            .collect()
    }

    fn combine(&self, op: u8, left: Rows, right: Rows, colls: &[Coll]) -> Result<Rows, Error> {
        let cmp_row = |a: &Vec<V>, b: &Vec<V>| -> Ordering {
            for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                let c = mem_compare(x, y, colls.get(i).copied().unwrap_or(Coll::Binary));
                if c != Ordering::Equal {
                    return c;
                }
            }
            Ordering::Equal
        };
        let distinct_sorted = |mut v: Vec<Vec<V>>| -> Vec<Vec<V>> {
            v.sort_by(cmp_row);
            v.dedup_by(|a, b| cmp_row(a, b) == Ordering::Equal);
            v
        };
        Ok(match op {
            tk::ALL => {
                let ordered = left.ordered && right.ordered;
                let mut rows = left.rows;
                rows.extend(right.rows);
                Rows { rows, ordered }
            }
            tk::UNION => {
                let mut all = left.rows;
                all.extend(right.rows);
                Rows {
                    rows: distinct_sorted(all),
                    ordered: true,
                }
            }
            tk::EXCEPT => {
                let r = distinct_sorted(right.rows);
                let rows = distinct_sorted(left.rows)
                    .into_iter()
                    .filter(|x| r.binary_search_by(|y| cmp_row(y, x)).is_err())
                    .collect();
                Rows {
                    rows,
                    ordered: true,
                }
            }
            tk::INTERSECT => {
                let r = distinct_sorted(right.rows);
                let rows = distinct_sorted(left.rows)
                    .into_iter()
                    .filter(|x| r.binary_search_by(|y| cmp_row(y, x)).is_ok())
                    .collect();
                Rows {
                    rows,
                    ordered: true,
                }
            }
            _ => return Err(internal("unknown compound operator")),
        })
    }

    /// LIMIT / OFFSET (`OP_MustBeInt`: a value that is not an integer is `datatype mismatch`).
    fn apply_limit(&self, s: &Select, outer: &Cx, rows: &mut Rows) -> Result<(), Error> {
        let Some(le) = &s.limit else { return Ok(()) };
        if self.no_limit.borrow().contains(&flatten::ptr(s)) {
            return Ok(());
        }
        let mut cx = outer.with_frames(&[]);
        let must_be_int = |v: V| -> Result<i64, Error> {
            let v = value::apply_affinity(v, crate::schema::AFF_NUMERIC);
            match v {
                V::Int(i) => Ok(i),
                _ => Err(runtime("datatype mismatch")),
            }
        };
        let limit = must_be_int(self.expr(le, &mut cx)?)?;
        let offset = match &s.offset {
            Some(o) => must_be_int(self.expr(o, &mut cx)?)?.max(0),
            None => 0,
        };
        let n = rows.rows.len();
        let off = usize::try_from(offset).unwrap_or(usize::MAX).min(n);
        let take = if limit < 0 {
            n - off
        } else {
            usize::try_from(limit).unwrap_or(usize::MAX).min(n - off)
        };
        if !rows.ordered && (off > 0 || take < n) {
            self.mark_uncertain("LIMIT/OFFSET over rows in an order the query planner chooses");
        }
        rows.rows = rows.rows.drain(off..off + take).collect();
        Ok(())
    }

    /// One SELECT of a compound (or a simple SELECT, with its ORDER BY and LIMIT when
    /// `own_order`).
    fn select_core(&self, s: &Select, outer: &Cx, own_order: bool) -> Result<Rows, Error> {
        let skip_order = self.skip_order.replace(false);
        // `SELECT ... FROM <recursive CTE> LIMIT n`: SQLite runs the CTE as a co-routine and
        // stops when the LIMIT is reached (an endless CTE is fine); evaluate the CTE with a
        // growing cap on its rows until the result no longer depends on the cap.
        if own_order
            && s.order_by.is_none()
            && s.group_by.is_none()
            && s.flags & (sf::AGGREGATE | sf::DISTINCT) == 0
            && !s.distinct
            && s.src.len() == 1
            && self.cte_cap.get().is_none()
            && let Some(limit) = &s.limit
            && let Some(it) = s.src.first()
            && it.subquery.as_deref().is_some_and(is_recursive_cte)
            && s.elist.iter().all(|i| {
                let mut w = Vec::new();
                collect_windows(&i.expr, &mut w);
                w.is_empty()
            })
        {
            let mut cx = outer.with_frames(&[]);
            let lim = self.expr(limit, &mut cx)?.as_int();
            if lim >= 0 {
                let mut cap = 16usize;
                loop {
                    self.cte_cap.set(Some((it.cursor, cap)));
                    self.cte_truncated.set(false);
                    self.skip_order.set(skip_order);
                    let r = self.select_core_inner(s, outer, own_order);
                    self.cte_cap.set(None);
                    let r = r?;
                    if !self.cte_truncated.get() || r.rows.len() as i64 >= lim {
                        return Ok(r);
                    }
                    cap = cap.saturating_mul(4);
                    if cap as u64 > BUDGET {
                        // An endless CTE whose rows never satisfy the LIMIT: SQLite runs until
                        // memory runs out.
                        return Err(runtime("out of memory"));
                    }
                }
            }
        }
        self.skip_order.set(skip_order);
        self.select_core_inner(s, outer, own_order)
    }

    fn select_core_inner(&self, s: &Select, outer: &Cx, own_order: bool) -> Result<Rows, Error> {
        let skip_order = self.skip_order.replace(false);
        // 1. FROM and WHERE.
        self.own_order_now.set(own_order);
        let (combos, mut ordered) = self.joined_rows(s, outer)?;
        let flat_limit = self.pending_limit.borrow_mut().take();
        self.spend(combos.len() as u64)?;
        // 2. Aggregation.
        let is_agg = s.group_by.is_some() || s.flags & sf::AGGREGATE != 0;
        // Each base row: frames + optional group.
        let mut base: Vec<(Vec<Frame>, Option<Rc<Group>>)> = Vec::new();
        if is_agg {
            let groups = self.group(s, outer, combos, &mut ordered)?;
            for g in groups {
                let g = Rc::new(g);
                if let Some(h) = &s.having {
                    let mut cx = outer.with_frames(&g.rep);
                    cx.group = Some(g.clone());
                    if self.cond(h, &mut cx)? != Some(true) {
                        continue;
                    }
                }
                base.push((g.rep.clone(), Some(g)));
            }
        } else {
            base = combos.into_iter().map(|c| (c, None)).collect();
        }
        // 3. Window functions.
        let mut wins: Vec<Option<Rc<HashMap<usize, V>>>> = vec![None; base.len()];
        let mut win_exprs: Vec<&Expr> = Vec::new();
        for it in &s.elist {
            collect_windows(&it.expr, &mut win_exprs);
        }
        for t in s.order_by.iter().flatten() {
            collect_windows(&t.expr, &mut win_exprs);
        }
        if !win_exprs.is_empty() {
            let order = self.windows(&win_exprs, &base, outer, &mut wins, &mut ordered)?;
            // Rows come out in the order the (last) window sorted them.
            let mut nb = Vec::with_capacity(base.len());
            let mut nw = Vec::with_capacity(base.len());
            for i in order {
                if let (Some(b), Some(w)) = (base.get(i), wins.get(i)) {
                    nb.push(b.clone());
                    nw.push(w.clone());
                }
            }
            base = nb;
            wins = nw;
        }
        // 4. Projection (+ ORDER BY keys, + the subtypes a flattening parent reads).
        let want = self.want.borrow().get(&flatten::ptr(s)).cloned();
        let mut out: Vec<(Vec<V>, Vec<V>)> = Vec::with_capacity(base.len());
        let ob: &[SortItem] = if own_order && !skip_order {
            s.order_by.as_deref().unwrap_or_default()
        } else {
            &[]
        };
        for (i, (frames, g)) in base.iter().enumerate() {
            let mut cx = outer.with_frames(frames);
            cx.group = g.clone();
            cx.win = wins.get(i).cloned().flatten();
            let mut row = Vec::with_capacity(s.elist.len());
            let mut subtypes: Vec<V> = Vec::new();
            for (ci, it) in s.elist.iter().enumerate() {
                row.push(self.expr(&it.expr, &mut cx)?);
                if let Some(w) = &want {
                    let keep = match w {
                        Want::Any => ci == 0,
                        Want::Bare(left) => {
                            it.expr.op == tk::COLUMN
                                && left.get(ci).cloned().flatten() == self.expr_coll(&it.expr)
                        }
                    };
                    subtypes.push(V::Int(if keep {
                        i64::from(self.subtype.get())
                    } else {
                        0
                    }));
                }
            }
            let mut keys = Vec::with_capacity(ob.len());
            for t in ob {
                if t.order_by_col > 0
                    && let Some(v) = row.get(usize::from(t.order_by_col) - 1)
                {
                    keys.push(v.clone());
                } else {
                    keys.push(self.expr(&t.expr, &mut cx)?);
                }
            }
            row.extend(subtypes);
            out.push((keys, row));
        }
        // 5. DISTINCT.
        if s.distinct || s.flags & sf::DISTINCT != 0 {
            let colls: Vec<Coll> = s
                .elist
                .iter()
                .map(|it| Coll::from_name(self.expr_coll(&it.expr).as_deref()))
                .collect();
            let mut kept: Vec<(Vec<V>, Vec<V>)> = Vec::new();
            for (k, r) in out {
                let dup = kept.iter().any(|(_, x)| {
                    x.iter().zip(r.iter()).enumerate().all(|(i, (a, b))| {
                        mem_compare(a, b, colls.get(i).copied().unwrap_or(Coll::Binary))
                            == Ordering::Equal
                    })
                });
                if !dup {
                    kept.push((k, r));
                }
            }
            out = kept;
        }
        // 6. ORDER BY.
        let mut rows_out: Vec<Vec<V>>;
        if !ob.is_empty() {
            let specs: Vec<(Coll, bool, bool)> = ob
                .iter()
                .map(|t| {
                    (
                        Coll::from_name(self.expr_coll(&t.expr).as_deref()),
                        t.desc,
                        nulls_first(t),
                    )
                })
                .collect();
            rows_out = self.sort_keyed(out, &specs, &mut ordered);
        } else {
            rows_out = out.into_iter().map(|(_, r)| r).collect();
        }
        let mut rows = Rows {
            rows: std::mem::take(&mut rows_out),
            ordered,
        };
        if own_order {
            self.apply_limit(s, outer, &mut rows)?;
        }
        if let Some(le) = flat_limit {
            let lim = Select {
                limit: Some(le),
                ..Select::default()
            };
            self.apply_limit(&lim, outer, &mut rows)?;
        }
        Ok(rows)
    }

    /// `flattenSubquery`'s restrictions for a FROM subquery with LIMIT under an outer ORDER BY
    /// (the only case where flattening changes the rows): when it is flattened, the outer
    /// ORDER BY sorts the subquery's rows before its LIMIT applies.
    fn limit_flattened(&self, sub: &Select, parent: &Select) -> bool {
        let has_win = |x: &Select| {
            let mut w = Vec::new();
            for it in &x.elist {
                collect_windows(&it.expr, &mut w);
            }
            for t in x.order_by.iter().flatten() {
                collect_windows(&t.expr, &mut w);
            }
            !w.is_empty()
        };
        let parent_agg = parent.group_by.is_some() || parent.flags & sf::AGGREGATE != 0;
        // A parent running without its LIMIT (itself merged into an outer ORDER BY).
        let parent_limit = (parent.limit.is_some()
            && !self.no_limit.borrow().contains(&flatten::ptr(parent)))
            || self.limit_one.borrow().contains(&flatten::ptr(parent));
        let parent_distinct = parent.distinct || parent.flags & sf::DISTINCT != 0;
        if sub.limit.is_none()
            || parent.order_by.is_none()
            || has_win(parent)
            || has_win(sub)
            || parent_limit
            || sub.offset.is_some()
            || !self.own_order_now.get()
            || sub.src.is_empty()
            || sub.distinct
            || sub.flags & sf::DISTINCT != 0
            || parent.src.len() > 1
            || parent_agg
            || sub.order_by.is_some()
            || parent.where_.is_some()
            || parent_distinct
            || sub.flags & sf::RECURSIVE != 0
        {
            return false;
        }
        // A compound subquery with LIMIT is not flattened (observed with the Go build: the
        // LIMIT applies to the compound before the outer ORDER BY).
        if sub.prior.is_some() {
            return false;
        }
        true
    }

    /// Stable sort by keys; ties between rows that differ make the order uncertain.
    fn sort_keyed(
        &self,
        mut v: Vec<(Vec<V>, Vec<V>)>,
        specs: &[(Coll, bool, bool)],
        ordered: &mut bool,
    ) -> Vec<Vec<V>> {
        let cmp = |a: &Vec<V>, b: &Vec<V>| -> Ordering {
            for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                let (coll, desc, nf) = specs.get(i).copied().unwrap_or((Coll::Binary, false, true));
                let c = match (x.is_null(), y.is_null()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => {
                        if nf {
                            Ordering::Less
                        } else {
                            Ordering::Greater
                        }
                    }
                    (false, true) => {
                        if nf {
                            Ordering::Greater
                        } else {
                            Ordering::Less
                        }
                    }
                    _ => {
                        let c = mem_compare(x, y, coll);
                        if desc { c.reverse() } else { c }
                    }
                };
                if c != Ordering::Equal {
                    return c;
                }
            }
            Ordering::Equal
        };
        v.sort_by(|a, b| cmp(&a.0, &b.0));
        let mut certain = true;
        for w in v.windows(2) {
            if let (Some(a), Some(b)) = (w.first(), w.get(1))
                && cmp(&a.0, &b.0) == Ordering::Equal
                && a.1 != b.1
            {
                certain = false;
            }
        }
        // SQLite's sorter is stable (vdbeSorterMerge takes the earlier record on a tie; the
        // ephemeral index used with LIMIT adds a sequence number): ties keep the input order.
        *ordered = certain || *ordered;
        v.into_iter().map(|(_, r)| r).collect()
    }

    // ------------------------------------------------------------------ FROM / WHERE

    /// The joined rows of a SELECT's FROM clause that pass its WHERE clause (plain nested
    /// loops in FROM order), and whether their order is certainly the query planner's.
    fn joined_rows(&self, s: &Select, outer: &Cx) -> Result<(Vec<Vec<Frame>>, bool), Error> {
        let mut on_terms: HashMap<i32, Vec<&Expr>> = HashMap::new();
        let mut filters: Vec<&Expr> = Vec::new();
        if let Some(w) = &s.where_ {
            split_where(w, &mut on_terms, &mut filters);
        }
        // Each combination of rows, with the position of each item's row in that item.
        let mut combos: Vec<(Vec<Frame>, Vec<usize>)> = vec![(Vec::new(), Vec::new())];
        let mut multi = 0usize;
        let mut ordered = true;
        let mut prev_cursors: Vec<i32> = Vec::new();
        for it in &s.src {
            let outer_join = it.jointype & jt::LEFT != 0;
            let right_join = it.jointype & jt::RIGHT != 0;
            let ons = on_terms.get(&it.cursor).cloned().unwrap_or_default();
            let correlated = it.func_args.is_some();
            let mut fixed: Option<(Rc<Vec<SrcRow>>, bool)> = None;
            if !correlated {
                let cx = outer.with_frames(&[]);
                let (r, o) = self.item_rows(it, &cx, s)?;
                fixed = Some((Rc::new(r), o));
            }
            let mut next: Vec<(Vec<Frame>, Vec<usize>)> = Vec::new();
            let mut matched_right: Vec<bool> = Vec::new();
            // A correlated table-valued function on the right of a RIGHT JOIN: its matched
            // rows by rowid.
            let mut matched_ids: std::collections::HashSet<i64> = std::collections::HashSet::new();
            let mut max_rows = 0usize;
            for (combo, pos) in &combos {
                let (rows, ord) = match (&fixed, correlated) {
                    (Some((r, o)), false) => (r.clone(), *o),
                    _ => {
                        let cx = outer.with_frames(combo);
                        let (r, o) = self.item_rows(it, &cx, s)?;
                        (Rc::new(r), o)
                    }
                };
                ordered &= ord;
                max_rows = max_rows.max(rows.len());
                if matched_right.len() < rows.len() {
                    matched_right.resize(rows.len(), false);
                }
                let mut any = false;
                for (k, (rowid, vals)) in rows.iter().enumerate() {
                    let mut cand = combo.clone();
                    cand.push(Frame {
                        cursor: it.cursor,
                        rowid: *rowid,
                        vals: Some(vals.clone()),
                    });
                    let mut ok = true;
                    if !ons.is_empty() {
                        let mut cx = outer.with_frames(&cand);
                        for t in &ons {
                            if self.cond(t, &mut cx)? != Some(true) {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        any = true;
                        if let Some(m) = matched_right.get_mut(k) {
                            *m = true;
                        }
                        matched_ids.insert(*rowid);
                        let mut p = pos.clone();
                        p.push(k);
                        next.push((cand, p));
                    }
                }
                if !any && outer_join {
                    let mut cand = combo.clone();
                    cand.push(Frame {
                        cursor: it.cursor,
                        rowid: 0,
                        vals: None,
                    });
                    let mut p = pos.clone();
                    p.push(usize::MAX);
                    next.push((cand, p));
                }
                self.spend(rows.len() as u64)?;
            }
            if right_join {
                // Unmatched rows of the right table, with NULL rows for everything before.
                let (rows, by_id) = match &fixed {
                    Some((r, _)) => (r.clone(), false),
                    None => {
                        // The unmatched-rows pass runs the function with the left tables'
                        // columns NULL.
                        let nulls: Vec<Frame> = prev_cursors
                            .iter()
                            .map(|&c| Frame {
                                cursor: c,
                                rowid: 0,
                                vals: None,
                            })
                            .collect();
                        let cx = outer.with_frames(&nulls);
                        (Rc::new(self.item_rows(it, &cx, s)?.0), true)
                    }
                };
                for (k, (rowid, vals)) in rows.iter().enumerate() {
                    let matched = if by_id {
                        matched_ids.contains(rowid)
                    } else {
                        matched_right.get(k).copied().unwrap_or(false)
                    };
                    if matched {
                        continue;
                    }
                    let mut cand: Vec<Frame> = prev_cursors
                        .iter()
                        .map(|&c| Frame {
                            cursor: c,
                            rowid: 0,
                            vals: None,
                        })
                        .collect();
                    cand.push(Frame {
                        cursor: it.cursor,
                        rowid: *rowid,
                        vals: Some(vals.clone()),
                    });
                    let mut p = vec![usize::MAX; prev_cursors.len()];
                    p.push(k);
                    next.push((cand, p));
                }
            }
            if max_rows > 1 {
                multi += 1;
            }
            prev_cursors.push(it.cursor);
            combos = next;
        }
        let mut out = Vec::new();
        for (c, _) in combos {
            let mut cx = outer.with_frames(&c);
            let mut ok = true;
            for t in &filters {
                if self.cond(t, &mut cx)? != Some(true) {
                    ok = false;
                    break;
                }
            }
            if ok {
                out.push(c);
            }
        }
        if multi > 1 {
            ordered = false;
        }
        Ok((out, ordered))
    }

    /// The rows of one FROM item (and whether their order is certain).
    fn item_rows(
        &self,
        it: &SrcItem,
        cx: &Cx,
        parent: &Select,
    ) -> Result<(Vec<SrcRow>, bool), Error> {
        if it.is_recursive {
            let b = self.recursive.borrow();
            return Ok((b.get(&it.cursor).cloned().unwrap_or_default(), true));
        }
        if let Some(sub) = &it.subquery {
            if is_recursive_cte(sub) {
                let cap = match self.cte_cap.get() {
                    Some((c, n)) if c == it.cursor => Some(n),
                    _ => None,
                };
                let r = self.recursive_cte(sub, cx, cap)?;
                return Ok((
                    r.rows.into_iter().map(|row| (0, Rc::new(row))).collect(),
                    r.ordered,
                ));
            }
            // sqlite3Select drops the ORDER BY of a FROM subquery without LIMIT when the outer
            // query has its own ORDER BY or is a join (SQLITE_OmitOrderBy).
            let drop = sub.order_by.is_some()
                && sub.limit.is_none()
                && (parent.order_by.is_some() || parent.src.len() > 1);
            // A subquery with LIMIT that the query flattener merges into an outer query with
            // ORDER BY: all its rows, the LIMIT applied after the outer ORDER BY.
            let flat = self.is_flattened(sub);
            if flat {
                self.st_slots
                    .borrow_mut()
                    .insert(it.cursor, Slot::After(sub.elist.len()));
            }
            if self.limit_flattened(sub, parent) {
                // The subquery runs without its LIMIT (the same tree, so that the plan still
                // knows its nested subqueries).
                if flat {
                    self.want_subtypes(sub, false);
                }
                self.no_limit.borrow_mut().insert(flatten::ptr(sub));
                self.skip_order.set(drop);
                let r = self.select_in(sub, cx);
                self.no_limit.borrow_mut().remove(&flatten::ptr(sub));
                let r = r?;
                *self.pending_limit.borrow_mut() = sub.limit.clone();
                return Ok((
                    r.rows.into_iter().map(|row| (0, Rc::new(row))).collect(),
                    r.ordered,
                ));
            }
            if flat {
                self.want_subtypes(sub, false);
            }
            self.skip_order.set(drop);
            let r = self.select_in(sub, cx)?;
            return Ok((
                r.rows.into_iter().map(|row| (0, Rc::new(row))).collect(),
                r.ordered,
            ));
        }
        let Some(t) = it.tab.and_then(|id| self.tab(id)) else {
            return Err(internal("a FROM term without a table"));
        };
        let name = it.name.clone().unwrap_or_default();
        let schema = self.src.schema();
        let is_master = t.tnum == 1;
        if !is_master && schema.find_table(&name).is_none() {
            // An eponymous table-valued function: sqlite3WhereTabFuncArgs checks the number
            // of arguments against the hidden columns while the statement is prepared.
            let hidden = t.cols.iter().filter(|c| c.hidden).count();
            let nargs = it.func_args.as_ref().map(Vec::len).unwrap_or(0);
            if nargs > hidden {
                return Err(runtime(format!(
                    "too many arguments on {name}() - max {hidden}"
                )));
            }
            let mut c = cx.with_frames(&[]);
            let mut argv = Vec::new();
            for a in it.func_args.iter().flatten() {
                argv.push(self.expr(a, &mut c)?);
            }
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "json_each" | "json_tree" | "jsonb_each" | "jsonb_tree"
            ) {
                self.st_slots.borrow_mut().insert(it.cursor, Slot::Each);
            }
            return Ok((self.tvf_rows(t, &name, &argv)?, true));
        }
        match &t.kind {
            TabKind::Ordinary => {
                let rows = self.ordinary_rows(t)?;
                Ok((
                    (*rows).clone(),
                    t.indexes
                        .iter()
                        .all(|x| t.without_rowid && x.idx_type == crate::schema::IDX_PK),
                ))
            }
            TabKind::Virtual { module, args } if module.eq_ignore_ascii_case("fts4aux") => {
                let langid = self.fts4aux_langid(it.cursor, parent, cx)?;
                Ok((self.fts4aux_rows(t, args, langid)?, true))
            }
            TabKind::Virtual { module, args } => {
                let rows = self.vtab_rows(t, module, args)?;
                Ok((rows, true))
            }
            _ => Err(internal("a FROM term of an unexpected kind")),
        }
    }

    /// The rows of an eponymous virtual table called as a table-valued function, `argv`
    /// constraining its hidden columns in order (`sqlite3WhereTabFuncArgs`).
    fn tvf_rows(&self, t: &Table, name: &str, argv: &[V]) -> Result<Vec<SrcRow>, Error> {
        let lower = name.to_ascii_lowercase();
        let hidden: Vec<usize> = t
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| c.hidden)
            .map(|(i, _)| i)
            .collect();
        if let Some(pragma) = lower.strip_prefix("pragma_") {
            // pragmaVtabFilter: azArg[] = the text of each constrained hidden column (a C
            // string), then `PRAGMA [%Q.]name[=%Q]`.
            let mut arg: Option<String> = None;
            let mut schema: Option<String> = None;
            for (k, v) in argv.iter().enumerate() {
                let Some(&ci) = hidden.get(k) else { break };
                let Some(text) = v.as_text() else { continue };
                let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
                let s =
                    crate::text::from_go_bytes(text.get(..end).unwrap_or_default()).into_owned();
                match t
                    .cols
                    .get(ci)
                    .map(|c| c.name.to_ascii_lowercase())
                    .as_deref()
                {
                    Some("arg") => arg = Some(s),
                    _ => schema = Some(s),
                }
            }
            let rows = self
                .src
                .pragma_rows(schema.as_deref(), pragma, arg.as_deref())?;
            self.spend(rows.len() as u64)?;
            let n_res = t.cols.len() - hidden.len();
            let mut out = Vec::with_capacity(rows.len());
            for (i, r) in rows.into_iter().enumerate() {
                let mut row: Vec<V> = r.iter().take(n_res).map(V::from_value).collect();
                row.resize(n_res, V::Null);
                for &ci in &hidden {
                    let v = match t
                        .cols
                        .get(ci)
                        .map(|c| c.name.to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("arg") => arg.as_deref(),
                        _ => schema.as_deref(),
                    };
                    row.push(match v {
                        Some(s) => V::Text(crate::text::to_go_bytes(s).into_owned()),
                        None => V::Null,
                    });
                }
                out.push((i as i64 + 1, Rc::new(row)));
            }
            return Ok(out);
        }
        match lower.as_str() {
            // fts3tkBestIndex finds no `input = ?` constraint: the plan it returns makes the
            // statement fail (observed with the Go build: `SQL logic error`).
            "fts3tokenize" => Err(runtime("SQL logic error")),
            "json_each" | "json_tree" | "jsonb_each" | "jsonb_tree" => {
                json::each_rows(self, &lower, argv)
            }
            _ => Err(Error::Internal(format!(
                "rows of the eponymous table {name}"
            ))),
        }
    }

    fn ordinary_rows(&self, t: &Table) -> Result<Rc<Vec<SrcRow>>, Error> {
        let key = format!("{}\u{0}{}", t.tnum, t.name);
        if let Some(r) = self.table_cache.borrow().get(&key) {
            return Ok(r.clone());
        }
        let raw = self.src.table_rows(t)?;
        self.spend(raw.len() as u64)?;
        let rows: Vec<SrcRow> = raw
            .into_iter()
            .map(|(rowid, vals)| (rowid, Rc::new(vals.iter().map(V::from_value).collect())))
            .collect();
        let rows = Rc::new(rows);
        self.table_cache.borrow_mut().insert(key, rows.clone());
        Ok(rows)
    }

    /// Full scans of the virtual tables whose rows live in shadow tables.
    fn vtab_rows(&self, t: &Table, module: &str, args: &[String]) -> Result<Vec<SrcRow>, Error> {
        let m = module.to_ascii_lowercase();
        match m.as_str() {
            "fts3" | "fts4" => self.fts3_rows(t, args),
            "fts5" => self.fts5_rows(t, args),
            "rtree" | "rtree_i32" => self.rtree_rows(t, args, m == "rtree_i32"),
            // fts3tokenize has no rows without an `input = ?` constraint (`SQL logic error`).
            "fts3tokenize" => Err(runtime("SQL logic error")),
            "fts4aux" => self.fts4aux_rows(t, args, 0),
            "fts5vocab" => self.fts5vocab_rows(t, args),
            _ => Err(runtime(format!("no such module: {module}"))),
        }
    }

    /// The language id `fts3auxBestIndexMethod` / `fts3auxFilterMethod` pass for the fts4aux
    /// table of `cursor`: the last usable `languageid = <constant>` term of the WHERE clause
    /// (either side, BINARY collation), as `sqlite3_value_int`, negative values read as 0;
    /// 0 without one. The other constraints only narrow the term range, which the WHERE
    /// clause filters the same way afterwards.
    fn fts4aux_langid(&self, cursor: i32, parent: &Select, cx: &Cx) -> Result<i64, Error> {
        fn constant(e: &Expr) -> bool {
            e.col.is_none()
                && e.select.is_none()
                && e.win.is_none()
                && e.op != tk::COLLATE
                && e.op != tk::COLUMN
                && e.op != tk::AGG_FUNCTION
                && e.left.as_deref().is_none_or(constant)
                && e.right.as_deref().is_none_or(constant)
                && e.list.iter().flatten().all(constant)
        }
        let is_langid = |e: &Expr| {
            e.op == tk::COLUMN
                && e.col
                    .as_ref()
                    .is_some_and(|c| c.cursor == cursor && c.icol == 4)
        };
        let mut on = HashMap::new();
        let mut terms = Vec::new();
        if let Some(w) = &parent.where_ {
            split_where(w, &mut on, &mut terms);
        }
        let mut value: Option<&Expr> = None;
        for t in terms {
            if t.op != tk::EQ {
                continue;
            }
            let (Some(l), Some(r)) = (t.left.as_deref(), t.right.as_deref()) else {
                continue;
            };
            if is_langid(l) && constant(r) {
                value = Some(r);
            } else if is_langid(r) && constant(l) {
                value = Some(l);
            }
        }
        let Some(e) = value else { return Ok(0) };
        let mut c = cx.with_frames(&[]);
        let v = self.expr(e, &mut c)?;
        Ok(i64::from((v.as_int() as i32).max(0)))
    }

    /// fts4aux rows (`fts3auxFilterMethod` with no term constraint): the terms of the
    /// fts3/fts4 index named by the module argument for language id `langid`, from its
    /// `%_segdir` and `%_segments` tables (see [`fts3aux`]).
    fn fts4aux_rows(&self, t: &Table, args: &[String], langid: i64) -> Result<Vec<SrcRow>, Error> {
        let fts = crate::token::dequote(args.first().map(String::as_str).unwrap_or("").trim());
        let schema = self.src.schema();
        // sqlite3Fts3AllSegdirs: "SELECT idx, start_block, leaves_end_block, end_block, root
        // FROM 'main'.'<t>_segdir' WHERE level BETWEEN ? AND ? ORDER BY level DESC, idx ASC".
        // A table or column that does not exist fails the statement's preparation, which
        // xFilter reports as SQLITE_ERROR without a message.
        let logic = || runtime("SQL logic error");
        let corrupt = || runtime("database disk image is malformed");
        let Some(sd) = schema.find_table(&format!("{fts}_segdir")) else {
            return Err(logic());
        };
        if !matches!(sd.kind, TabKind::Ordinary) {
            return Err(logic());
        }
        let col = |name: &str| sd.col_index(name).ok_or_else(logic);
        let (c_level, c_idx, c_start, c_leaves, c_root) = (
            col("level")?,
            col("idx")?,
            col("start_block")?,
            col("leaves_end_block")?,
            col("root")?,
        );
        col("end_block")?;
        let lo = langid * fts3aux::MAXLEVEL;
        let hi = lo + fts3aux::MAXLEVEL - 1;
        let in_range = |v: &V| match v {
            V::Int(i) => (lo..=hi).contains(i),
            V::Real(r) => *r >= lo as f64 && *r <= hi as f64,
            _ => false,
        };
        let rows = self.ordinary_rows(sd)?;
        let mut picked: Vec<&Rc<Vec<V>>> = rows
            .iter()
            .map(|(_, r)| r)
            .filter(|r| r.get(c_level).is_some_and(in_range))
            .collect();
        let get = |r: &Rc<Vec<V>>, i: usize| r.get(i).cloned().unwrap_or(V::Null);
        picked.sort_by(|a, b| {
            mem_compare(&get(b, c_level), &get(a, c_level), Coll::Binary)
                .then_with(|| mem_compare(&get(a, c_idx), &get(b, c_idx), Coll::Binary))
        });
        let segdirs: Vec<fts3aux::Segdir> = picked
            .iter()
            .map(|r| fts3aux::Segdir {
                start_block: get(r, c_start).as_int(),
                leaves_end_block: get(r, c_leaves).as_int(),
                root: match get(r, c_root) {
                    V::Null => None,
                    v => Some(v.as_bytes()),
                },
            })
            .collect();
        // sqlite3Fts3ReadBlock: sqlite3_blob_open on '<t>_segments'.block; any failure
        // (no such table or row, a value that is not TEXT or BLOB) is FTS_CORRUPT_VTAB.
        let blocks: Option<(Rc<Vec<SrcRow>>, usize)> =
            match schema.find_table(&format!("{fts}_segments")) {
                Some(st) if matches!(st.kind, TabKind::Ordinary) && !st.without_rowid => {
                    match st.col_index("block") {
                        Some(c) => Some((self.ordinary_rows(st)?, c)),
                        None => None,
                    }
                }
                _ => None,
            };
        let block = |id: i64| -> Result<Vec<u8>, fts3aux::Corrupt> {
            let Some((rows, c)) = &blocks else {
                return Err(fts3aux::Corrupt);
            };
            let i = rows
                .binary_search_by(|(rowid, _)| rowid.cmp(&id))
                .map_err(|_| fts3aux::Corrupt)?;
            match rows.get(i).and_then(|(_, r)| r.get(*c)) {
                Some(v @ (V::Text(_) | V::Blob(_))) => Ok(v.as_bytes()),
                _ => Err(fts3aux::Corrupt),
            }
        };
        let terms = fts3aux::scan(segdirs, &block).map_err(|_| corrupt())?;
        self.spend(terms.len() as u64)?;
        let mut out = Vec::new();
        let mut rowid: i64 = 0;
        for (term, stat) in terms {
            for (i, (n_doc, n_occ)) in stat.iter().enumerate() {
                if i > 0 && *n_doc <= 0 {
                    continue;
                }
                rowid += 1;
                let col = if i == 0 {
                    V::text("*")
                } else {
                    V::Int(i as i64 - 1)
                };
                let mut row = vec![
                    V::Text(term.clone()),
                    col,
                    V::Int(*n_doc),
                    V::Int(*n_occ),
                    V::Int(langid),
                ];
                row.resize(t.cols.len(), V::Null);
                out.push((rowid, Rc::new(row)));
            }
        }
        Ok(out)
    }

    /// fts5vocab rows (`fts5VocabOpenMethod` + `fts5VocabFilterMethod` without constraints):
    /// the terms of the fts5 table named by the first module argument (see [`fts5vocab`]).
    fn fts5vocab_rows(&self, t: &Table, args: &[String]) -> Result<Vec<SrcRow>, Error> {
        let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
        let dequote = |a: &str| -> String {
            match a.as_bytes().first() {
                Some(b'"' | b'\'' | b'[' | b'`') => {
                    crate::text::from_go_bytes(&crate::vtab::fts5_dequote(a.as_bytes()).0)
                        .into_owned()
                }
                _ => a.to_string(),
            }
        };
        let tbl = dequote(arg(0));
        let ty = dequote(arg(1));
        let kind = if ty.eq_ignore_ascii_case("col") {
            fts5vocab::Kind::Col
        } else if ty.eq_ignore_ascii_case("row") {
            fts5vocab::Kind::Row
        } else {
            fts5vocab::Kind::Instance
        };
        let schema = self.src.schema();
        // `SELECT t.<tbl> FROM main.<tbl> AS t WHERE t.<tbl> MATCH '*id'`: a table that is
        // missing, is not fts5 or does not connect leaves no fts5 cursor.
        let no_table = || runtime(format!("no such fts5 table: main.{tbl}"));
        let Some(ft) = schema.find_table(&tbl) else {
            return Err(no_table());
        };
        let TabKind::Virtual {
            module,
            args: ft_args,
        } = &ft.kind
        else {
            return Err(no_table());
        };
        if !module.eq_ignore_ascii_case("fts5") {
            return Err(no_table());
        }
        let cols = match self.src.vtab_columns(ft) {
            Ok(c) => c,
            Err(Error::Sqlite(_)) => return Err(no_table()),
            Err(e) => return Err(e),
        };
        let names: Vec<String> = cols
            .iter()
            .filter(|c| !c.hidden)
            .map(|c| c.name.clone())
            .collect();
        let detail = crate::vtab::fts5_detail(ft_args);
        let data = match schema.find_table(&format!("{}_data", ft.name)) {
            Some(d) if matches!(d.kind, TabKind::Ordinary) && !d.without_rowid => d
                .col_index("block")
                .map(|c| self.ordinary_rows(d).map(|r| (r, c)))
                .transpose()?,
            _ => None,
        };
        let idx = match schema.find_table(&format!("{}_idx", ft.name)) {
            Some(x) if matches!(x.kind, TabKind::Ordinary) => {
                match (
                    x.col_index("segid"),
                    x.col_index("term"),
                    x.col_index("pgno"),
                ) {
                    (Some(a), Some(b), Some(c)) => Some((self.ordinary_rows(x)?, a, b, c)),
                    _ => None,
                }
            }
            _ => None,
        };
        struct St {
            data: Option<(Rc<Vec<SrcRow>>, usize)>,
            idx: Option<(Rc<Vec<SrcRow>>, usize, usize, usize)>,
        }
        impl fts5vocab::Store for St {
            fn data(&self, rowid: i64) -> Result<Vec<u8>, fts5vocab::Fail> {
                let Some((rows, c)) = &self.data else {
                    return Err(fts5vocab::Fail::Corrupt);
                };
                let i = rows
                    .binary_search_by(|(r, _)| r.cmp(&rowid))
                    .map_err(|_| fts5vocab::Fail::Corrupt)?;
                match rows.get(i).and_then(|(_, r)| r.get(*c)) {
                    Some(v @ (V::Text(_) | V::Blob(_))) => Ok(v.as_bytes()),
                    _ => Err(fts5vocab::Fail::Corrupt),
                }
            }
            fn idx_page(&self, segid: i64) -> Result<Option<i64>, fts5vocab::Fail> {
                let Some((rows, cs, ct, cp)) = &self.idx else {
                    return Err(fts5vocab::Fail::Logic);
                };
                let key = V::Blob(b"0".to_vec());
                let mut best: Option<(&V, i64)> = None;
                for (_, r) in rows.iter() {
                    let (Some(s), Some(t)) = (r.get(*cs), r.get(*ct)) else {
                        continue;
                    };
                    if mem_compare(s, &V::Int(segid), Coll::Binary) != Ordering::Equal
                        || mem_compare(t, &key, Coll::Binary) == Ordering::Greater
                    {
                        continue;
                    }
                    if best
                        .is_none_or(|(b, _)| mem_compare(t, b, Coll::Binary) == Ordering::Greater)
                    {
                        let pg = r.get(*cp).map(V::as_int).unwrap_or(0);
                        best = Some((t, i64::from(pg as i32)));
                    }
                }
                Ok(best.map(|(_, p)| p))
            }
        }
        let st = St { data, idx };
        let rows = fts5vocab::rows(&st, detail, &names, kind).map_err(|f| match f {
            fts5vocab::Fail::Corrupt
            | fts5vocab::Fail::CorruptRowid(_)
            | fts5vocab::Fail::CorruptIter(..) => runtime("database disk image is malformed"),
            fts5vocab::Fail::Logic => runtime("SQL logic error"),
        })?;
        self.spend(rows.len() as u64)?;
        Ok(rows
            .into_iter()
            .map(|(rowid, mut r)| {
                r.resize(t.cols.len(), V::Null);
                (rowid, Rc::new(r))
            })
            .collect())
    }

    /// fts3/fts4 full scan: `%_content` in docid order (contentless tables give NULLs,
    /// `content=` tables read the named table).
    fn fts3_rows(&self, t: &Table, args: &[String]) -> Result<Vec<SrcRow>, Error> {
        let mut content: Option<String> = None;
        let mut lang: Option<String> = None;
        for a in args {
            if let Some((k, v)) = a.split_once('=') {
                let k = k.trim();
                let v = crate::token::dequote(v.trim());
                if k.eq_ignore_ascii_case("content") {
                    content = Some(v);
                } else if k.eq_ignore_ascii_case("languageid") {
                    lang = Some(v);
                }
            }
        }
        let user_cols: Vec<&Column> = t.cols.iter().filter(|c| !c.hidden).collect();
        let ncols = t.cols.len();
        let schema = self.src.schema();
        let make = |rowid: i64, vals: Vec<V>, langid: V| -> SrcRow {
            let mut row = vec![V::Null; ncols];
            for (i, v) in vals.into_iter().enumerate() {
                if let Some(slot) = row.get_mut(i) {
                    *slot = v;
                }
            }
            // Hidden columns: the table-named column, docid, [languageid].
            for (i, c) in t.cols.iter().enumerate() {
                if !c.hidden {
                    continue;
                }
                if crate::schema::stricmp(&c.name, "docid") {
                    if let Some(slot) = row.get_mut(i) {
                        *slot = V::Int(rowid);
                    }
                } else if lang
                    .as_deref()
                    .is_some_and(|l| crate::schema::stricmp(&c.name, l))
                    && let Some(slot) = row.get_mut(i)
                {
                    *slot = langid.clone();
                }
            }
            (rowid, Rc::new(row))
        };
        match content.as_deref() {
            // A full scan of a contentless fts4 table has no statement to read from (observed
            // with the Go build: `SQL logic error`).
            Some("") => Err(runtime("SQL logic error")),
            Some(name) => {
                let Some(ct) = schema.find_table(name) else {
                    return Err(runtime(format!("no such table: main.{name}")));
                };
                if !matches!(ct.kind, TabKind::Ordinary) {
                    // fts3's zReadExprlist: `SELECT rowid, "c".. FROM 'main'.'T' AS x ORDER BY
                    // rowid ASC`, run by SQLite (a view without a rowid fails).
                    let mut sql = String::from("SELECT rowid");
                    for c in &user_cols {
                        sql.push_str(&format!(", \"{}\"", c.name.replace('"', "\"\"")));
                    }
                    sql.push_str(&format!(
                        " FROM 'main'.'{}' AS x ORDER BY rowid ASC",
                        name.replace('\'', "''")
                    ));
                    let rows = self.src.query_sql(&sql)?;
                    let mut out = Vec::new();
                    for r in rows {
                        let rowid = r
                            .first()
                            .map(V::from_value)
                            .map(|v| v.as_int())
                            .unwrap_or(0);
                        let v: Vec<V> = r.iter().skip(1).map(V::from_value).collect();
                        out.push(make(rowid, v, V::Int(0)));
                    }
                    return Ok(out);
                }
                let rows = self.ordinary_rows(ct)?;
                let mut out = Vec::new();
                for (rowid, vals) in rows.iter() {
                    let mut v = Vec::new();
                    for c in &user_cols {
                        let i = ct.col_index(&c.name);
                        v.push(i.and_then(|i| vals.get(i).cloned()).unwrap_or(V::Null));
                    }
                    out.push(make(*rowid, v, V::Int(0)));
                }
                Ok(out)
            }
            None => {
                let cname = format!("{}_content", t.name);
                let Some(ct) = schema.find_table(&cname) else {
                    return Err(runtime(format!("no such table: main.{cname}")));
                };
                let rows = self.ordinary_rows(ct)?;
                let mut out = Vec::new();
                for (rowid, vals) in rows.iter() {
                    // docid, c0.., [langid]
                    let v: Vec<V> = (0..user_cols.len())
                        .map(|i| vals.get(i + 1).cloned().unwrap_or(V::Null))
                        .collect();
                    let langid = vals.get(user_cols.len() + 1).cloned().unwrap_or(V::Int(0));
                    out.push(make(*rowid, v, langid));
                }
                Ok(out)
            }
        }
    }

    /// rtree full scan (`rtreeFilter` without constraints + `rtreeStepToLeaf` / `rtreeNext`):
    /// the root search point at level depth+1, every cell scoring 0, SQLite's priority queue
    /// (`sPoint` + binary heap ordered by level) deciding the order leaves come out in; the
    /// auxiliary columns from `%_rowid`.
    fn rtree_rows(
        &self,
        t: &Table,
        args: &[String],
        i32_coords: bool,
    ) -> Result<Vec<SrcRow>, Error> {
        let schema = self.src.schema();
        let n_aux = args
            .iter()
            .skip(1)
            .filter(|a| a.trim_start().starts_with('+'))
            .count();
        let ncol = t.cols.len();
        let n_coord = ncol.saturating_sub(1 + n_aux);
        let node_name = format!("{}_node", t.name);
        let Some(nt) = schema.find_table(&node_name) else {
            return Err(runtime(format!("no such table: main.{node_name}")));
        };
        let nodes = self.ordinary_rows(nt)?;
        let corrupt = || runtime("database disk image is malformed");
        let node = |id: i64| -> Result<Vec<u8>, Error> {
            match nodes
                .iter()
                .find(|(n, _)| *n == id)
                .map(|(_, r)| r.get(1).cloned())
            {
                Some(Some(V::Blob(b))) => Ok(b),
                Some(Some(V::Null)) | Some(None) => Ok(Vec::new()),
                Some(Some(v)) => Ok(v.as_bytes()),
                None => Err(corrupt()),
            }
        };
        if !nodes.iter().any(|(id, _)| *id == 1) {
            return Ok(Vec::new());
        }
        let be16 = |d: &[u8], k: usize| -> usize {
            usize::from(d.get(k).copied().unwrap_or(0)) << 8
                | usize::from(d.get(k + 1).copied().unwrap_or(0))
        };
        let cell_size = 8 + 4 * n_coord;
        let root = node(1)?;
        let depth = be16(&root, 0);
        if depth > 40 {
            return Err(corrupt());
        }
        let aux: Option<Rc<Vec<SrcRow>>> = if n_aux > 0 {
            let rname = format!("{}_rowid", t.name);
            match schema.find_table(&rname) {
                Some(rt) => Some(self.ordinary_rows(rt)?),
                None => return Err(runtime(format!("no such table: main.{rname}"))),
            }
        } else {
            None
        };
        #[derive(Clone, Copy)]
        struct Pt {
            level: usize,
            id: i64,
            icell: usize,
        }
        let mut s_point: Option<Pt> = None;
        let mut heap: Vec<Pt> = Vec::new();
        fn lv(heap: &[Pt], i: usize) -> usize {
            heap.get(i).map(|p| p.level).unwrap_or(usize::MAX)
        }
        fn enqueue(heap: &mut Vec<Pt>, p: Pt) -> usize {
            heap.push(p);
            let mut i = heap.len() - 1;
            while i > 0 {
                let j = (i - 1) / 2;
                if lv(heap, i) >= lv(heap, j) {
                    break;
                }
                heap.swap(i, j);
                i = j;
            }
            i
        }
        fn new_point(s_point: &mut Option<Pt>, heap: &mut Vec<Pt>, p: Pt) {
            let first = s_point.or_else(|| heap.first().copied());
            if first.is_none_or(|f| f.level > p.level) {
                if let Some(old) = s_point.take() {
                    let at = enqueue(heap, p);
                    if let Some(slot) = heap.get_mut(at) {
                        *slot = old;
                    }
                }
                *s_point = Some(p);
            } else {
                enqueue(heap, p);
            }
        }
        fn pop(s_point: &mut Option<Pt>, heap: &mut Vec<Pt>) {
            if s_point.take().is_some() {
                return;
            }
            if heap.is_empty() {
                return;
            }
            let last = heap.len() - 1;
            heap.swap(0, last);
            heap.pop();
            let n = heap.len();
            let mut i = 0;
            loop {
                let j = i * 2 + 1;
                if j >= n {
                    break;
                }
                let k = j + 1;
                if k < n && lv(heap, k) < lv(heap, j) {
                    if lv(heap, k) < lv(heap, i) {
                        heap.swap(i, k);
                        i = k;
                    } else {
                        break;
                    }
                } else if lv(heap, j) < lv(heap, i) {
                    heap.swap(i, j);
                    i = j;
                } else {
                    break;
                }
            }
        }
        fn first_mut<'b>(s_point: &'b mut Option<Pt>, heap: &'b mut [Pt]) -> Option<&'b mut Pt> {
            match s_point {
                Some(p) => Some(p),
                None => heap.first_mut(),
            }
        }
        new_point(
            &mut s_point,
            &mut heap,
            Pt {
                level: depth + 1,
                id: 1,
                icell: 0,
            },
        );
        let mut out = Vec::new();
        loop {
            // rtreeStepToLeaf
            while let Some(mut p) = s_point.or_else(|| heap.first().copied()) {
                if p.level == 0 {
                    break;
                }
                let data = node(p.id)?;
                let n_cell = be16(&data, 2);
                if n_cell > 51 || 4 + n_cell * cell_size > data.len().max(4) {
                    return Err(corrupt());
                }
                let mut pushed = None;
                if p.icell < n_cell {
                    let off = 4 + cell_size * p.icell;
                    p.icell += 1;
                    // Write the advanced cell index back to the first point.
                    if let Some(f) = first_mut(&mut s_point, &mut heap) {
                        f.icell = p.icell;
                    }
                    let level = p.level - 1;
                    let x = if level > 0 {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(data.get(off..off + 8).unwrap_or(&[0; 8]));
                        Pt {
                            level,
                            id: i64::from_be_bytes(b),
                            icell: 0,
                        }
                    } else {
                        Pt {
                            level,
                            id: p.id,
                            icell: p.icell - 1,
                        }
                    };
                    if level > 0 && heap.iter().any(|q| q.id == x.id) {
                        return Err(corrupt());
                    }
                    if p.icell >= n_cell {
                        pop(&mut s_point, &mut heap);
                    }
                    new_point(&mut s_point, &mut heap, x);
                    pushed = Some(x);
                }
                let icell = match pushed {
                    Some(x) => x.icell,
                    None => p.icell,
                };
                if icell >= n_cell {
                    pop(&mut s_point, &mut heap);
                }
            }
            let Some(p) = s_point.or_else(|| heap.first().copied()) else {
                break;
            };
            self.spend(1)?;
            let data = node(p.id)?;
            let off = 4 + p.icell * cell_size;
            let Some(cell) = data.get(off..off + cell_size) else {
                return Err(corrupt());
            };
            let mut rid = [0u8; 8];
            rid.copy_from_slice(cell.get(..8).unwrap_or(&[0; 8]));
            let rowid = i64::from_be_bytes(rid);
            let mut row = vec![V::Int(rowid)];
            for k in 0..n_coord {
                let mut b = [0u8; 4];
                b.copy_from_slice(cell.get(8 + 4 * k..12 + 4 * k).unwrap_or(&[0; 4]));
                row.push(if i32_coords {
                    V::Int(i64::from(i32::from_be_bytes(b)))
                } else {
                    V::Real(f64::from(f32::from_be_bytes(b)))
                });
            }
            if let Some(aux) = &aux {
                let a = aux
                    .iter()
                    .find(|(id, _)| *id == rowid)
                    .map(|(_, r)| r.clone());
                for k in 0..n_aux {
                    row.push(
                        a.as_ref()
                            .and_then(|r| r.get(2 + k).cloned())
                            .unwrap_or(V::Null),
                    );
                }
            }
            row.resize(ncol, V::Null);
            out.push((rowid, Rc::new(row)));
            // rtreeNext
            pop(&mut s_point, &mut heap);
        }
        Ok(out)
    }

    /// `rtreecheck(T)` (`rtreeCheckTable`): "ok" or the report of a damaged tree.
    pub(crate) fn rtree_check(&self, tab: &str) -> Result<V, Error> {
        let schema = self.src.schema();
        let get = |suffix: &str| -> Result<Option<Rc<Vec<SrcRow>>>, Error> {
            match schema.find_table(&format!("{tab}{suffix}")) {
                Some(t) => Ok(Some(self.ordinary_rows(t)?)),
                None => Ok(None),
            }
        };
        let Some(t) = schema.find_table(tab) else {
            return Err(runtime("SQL logic error"));
        };
        let rowid_t = schema.find_table(&format!("{tab}_rowid"));
        let n_aux = rowid_t.map(|r| r.cols.len().saturating_sub(2)).unwrap_or(0);
        // `SELECT * FROM T`'s column count (an rtree declares one column per argument).
        let n_cols = match &t.kind {
            TabKind::Virtual { module, args }
                if module.eq_ignore_ascii_case("rtree")
                    || module.eq_ignore_ascii_case("rtree_i32") =>
            {
                args.len()
            }
            _ => t.cols.len(),
        };
        let n_dim = (n_cols.saturating_sub(1 + n_aux)) / 2;
        let b_int = matches!(&t.kind, TabKind::Virtual { module, .. } if module.eq_ignore_ascii_case("rtree_i32"));
        let mut report: Vec<String> = Vec::new();
        let mut n_err = 0;
        let mut msg = |m: String, report: &mut Vec<String>| {
            if n_err < 100 {
                report.push(m);
            }
            n_err += 1;
        };
        if n_dim < 1 {
            msg("Schema corrupt or not an rtree".into(), &mut report);
            return Ok(V::Text(report.join("\n").into_bytes()));
        }
        let Some(nodes) = get("_node")? else {
            return Err(runtime("SQL logic error"));
        };
        let rowids = get("_rowid")?;
        let parents = get("_parent")?;
        let mut ck = RCheck {
            nodes,
            rowids: rowids.clone(),
            parents: parents.clone(),
            n_dim,
            b_int,
            report: std::mem::take(&mut report),
            n_err,
            n_leaf: 0,
            n_nonleaf: 0,
        };
        ck.node(0, None, 1)?;
        let (n_leaf, n_nonleaf) = (ck.n_leaf, ck.n_nonleaf);
        report = std::mem::take(&mut ck.report);
        n_err = ck.n_err;
        let mut msg = |m: String, report: &mut Vec<String>| {
            if n_err < 100 {
                report.push(m);
            }
            n_err += 1;
        };
        for (suffix, rows, expect) in [
            ("_rowid", &rowids, n_leaf),
            ("_parent", &parents, n_nonleaf),
        ] {
            let Some(rows) = rows else {
                return Err(runtime("SQL logic error"));
            };
            let actual = rows.len() as i64;
            if actual != expect {
                msg(
                    format!(
                        "Wrong number of entries in %{suffix} table - expected {expect}, actual {actual}"
                    ),
                    &mut report,
                );
            }
        }
        Ok(V::Text(if report.is_empty() {
            b"ok".to_vec()
        } else {
            report.join("\n").into_bytes()
        }))
    }

    pub(crate) fn schema(&self) -> &Schema {
        self.src.schema()
    }

    /// fts5 full scan: `%_content` in rowid order.
    fn fts5_rows(&self, t: &Table, args: &[String]) -> Result<Vec<SrcRow>, Error> {
        let mut content: Option<String> = None;
        let mut content_rowid = String::from("rowid");
        for a in args {
            if let Some((k, v)) = a.split_once('=') {
                let k = k.trim();
                let v = crate::token::dequote(v.trim());
                if k.eq_ignore_ascii_case("content") {
                    content = Some(v);
                } else if k.eq_ignore_ascii_case("content_rowid") {
                    content_rowid = v;
                }
            }
        }
        let schema = self.src.schema();
        let user: Vec<usize> = t
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.hidden)
            .map(|(i, _)| i)
            .collect();
        match content.as_deref() {
            None => {}
            Some("") => {
                // Contentless: the rowids of %_docsize, every column NULL.
                let dname = format!("{}_docsize", t.name);
                let Some(dt) = schema.find_table(&dname) else {
                    return Err(runtime("SQL logic error"));
                };
                let rows = self.ordinary_rows(dt)?;
                return Ok(rows
                    .iter()
                    .map(|(rowid, _)| (*rowid, Rc::new(vec![V::Null; t.cols.len()])))
                    .collect());
            }
            Some(name) => {
                // FTS5_STMT_SCAN_ASC over the external content table.
                let q = |x: &str| format!("\"{}\"", x.replace('"', "\"\""));
                let mut sql = format!("SELECT T.{}", q(&content_rowid));
                for &i in &user {
                    if let Some(c) = t.cols.get(i) {
                        sql.push_str(&format!(", T.{}", q(&c.name)));
                    }
                }
                sql.push_str(&format!(
                    " FROM 'main'.{} T ORDER BY T.{} ASC",
                    q(name),
                    q(&content_rowid)
                ));
                let rows = self.src.query_sql(&sql)?;
                let mut out = Vec::new();
                for r in rows {
                    let rowid = r
                        .first()
                        .map(V::from_value)
                        .map(|v| v.as_int())
                        .unwrap_or(0);
                    let mut row = vec![V::Null; t.cols.len()];
                    for (k, &i) in user.iter().enumerate() {
                        if let Some(slot) = row.get_mut(i) {
                            *slot = r.get(k + 1).map(V::from_value).unwrap_or(V::Null);
                        }
                    }
                    out.push((rowid, Rc::new(row)));
                }
                return Ok(out);
            }
        }
        let cname = format!("{}_content", t.name);
        let Some(ct) = schema.find_table(&cname) else {
            return Err(runtime(format!("no such table: main.{cname}")));
        };
        let rows = self.ordinary_rows(ct)?;
        let mut out = Vec::new();
        for (rowid, vals) in rows.iter() {
            let mut row = vec![V::Null; t.cols.len()];
            for (k, &i) in user.iter().enumerate() {
                if let Some(slot) = row.get_mut(i) {
                    *slot = vals.get(k + 1).cloned().unwrap_or(V::Null);
                }
            }
            out.push((*rowid, Rc::new(row)));
        }
        Ok(out)
    }

    /// `generateWithRecursiveQuery`.
    fn recursive_cte(&self, s: &Select, outer: &Cx, cap: Option<usize>) -> Result<Rows, Error> {
        // The recursive terms are the rightmost SELECTs with SF_RECURSIVE.
        let mut rec: Vec<&Select> = Vec::new();
        let mut p = Some(s);
        let mut setup: Option<&Select> = None;
        while let Some(x) = p {
            if x.flags & sf::RECURSIVE != 0 {
                rec.push(x);
                p = x.prior.as_deref();
            } else {
                setup = Some(x);
                break;
            }
        }
        rec.reverse();
        let Some(setup) = setup else {
            return Err(internal("a recursive CTE without a setup SELECT"));
        };
        let distinct = s.op == tk::UNION;
        let ncol = s.elist.len();
        let colls = self.compound_colls(s, ncol);
        let rec_cursor = rec
            .first()
            .and_then(|r| r.src.iter().find(|i| i.is_recursive))
            .map(|i| i.cursor)
            .unwrap_or(-1);
        let setup_rows = self.select_in(setup, outer)?;
        let cmp_row = |a: &Vec<V>, b: &Vec<V>| -> bool {
            a.iter().zip(b.iter()).enumerate().all(|(i, (x, y))| {
                mem_compare(x, y, colls.get(i).copied().unwrap_or(Coll::Binary)) == Ordering::Equal
            })
        };
        let mut seen: Vec<Vec<V>> = Vec::new();
        let mut queue: std::collections::VecDeque<Vec<V>> = std::collections::VecDeque::new();
        let mut push = |row: Vec<V>, queue: &mut std::collections::VecDeque<Vec<V>>| {
            if distinct {
                if seen.iter().any(|x| cmp_row(x, &row)) {
                    return;
                }
                seen.push(row.clone());
            }
            queue.push_back(row);
        };
        let mut ordered = setup_rows.ordered;
        for r in setup_rows.rows {
            push(r, &mut queue);
        }
        // LIMIT / OFFSET count output rows.
        let mut cx = outer.with_frames(&[]);
        let limit = match &s.limit {
            Some(l) => Some(self.expr(l, &mut cx)?.as_int()),
            None => None,
        };
        let mut offset = match &s.offset {
            Some(o) => self.expr(o, &mut cx)?.as_int().max(0),
            None => 0,
        };
        // With ORDER BY the queue is a priority queue: the smallest row by the ORDER BY terms
        // (then the insertion sequence: OP_Sequence) is taken next.
        let order: Option<QueueOrder> = s.order_by.as_ref().map(|ob| {
            let idx = ob
                .iter()
                .map(|t| usize::from(t.order_by_col).saturating_sub(1))
                .collect();
            let specs = ob
                .iter()
                .map(|t| {
                    let i = usize::from(t.order_by_col).saturating_sub(1);
                    let c = match self.explicit_coll(&t.expr) {
                        Some(c) => c,
                        None => colls.get(i).copied().unwrap_or(Coll::Binary),
                    };
                    (c, t.desc, nulls_first(t))
                })
                .collect();
            (idx, specs)
        });
        let take_next = |queue: &mut std::collections::VecDeque<Vec<V>>| -> Option<Vec<V>> {
            match &order {
                None => queue.pop_front(),
                Some((idx, specs)) => {
                    let key = |r: &Vec<V>| -> Vec<V> {
                        idx.iter()
                            .map(|&i| r.get(i).cloned().unwrap_or(V::Null))
                            .collect()
                    };
                    let mut best: Option<(usize, Vec<V>)> = None;
                    for (k, r) in queue.iter().enumerate() {
                        let kr = key(r);
                        let better = match &best {
                            None => true,
                            Some((_, kb)) => sort_cmp(&kr, kb, specs) == Ordering::Less,
                        };
                        if better {
                            best = Some((k, kr));
                        }
                    }
                    best.and_then(|(k, _)| queue.remove(k))
                }
            }
        };
        let mut out: Vec<Vec<V>> = Vec::new();
        while let Some(row) = take_next(&mut queue) {
            if limit.is_some_and(|l| l >= 0 && out.len() as i64 >= l) {
                break;
            }
            if cap.is_some_and(|c| out.len() >= c) {
                self.cte_truncated.set(true);
                break;
            }
            self.spend(1)?;
            if offset > 0 {
                offset -= 1;
            } else {
                out.push(row.clone());
            }
            if limit.is_some_and(|l| l >= 0 && out.len() as i64 >= l) {
                break;
            }
            let prev = self
                .recursive
                .borrow_mut()
                .insert(rec_cursor, vec![(0, Rc::new(row))]);
            let mut produced: Vec<Vec<V>> = Vec::new();
            for r in &rec {
                let rr = self.select_core(r, outer, false);
                match rr {
                    Ok(rows) => {
                        ordered &= rows.ordered;
                        produced.extend(rows.rows);
                    }
                    Err(e) => {
                        restore(&self.recursive, rec_cursor, prev);
                        return Err(e);
                    }
                }
            }
            restore(&self.recursive, rec_cursor, prev);
            for r in produced {
                push(r, &mut queue);
            }
        }
        Ok(Rows { rows: out, ordered })
    }

    // ------------------------------------------------------------------ GROUP BY

    fn group(
        &self,
        s: &Select,
        outer: &Cx,
        combos: Vec<Vec<Frame>>,
        ordered: &mut bool,
    ) -> Result<Vec<Group>, Error> {
        // min()/max() aggregates decide which row bare columns read (updateAccumulator's
        // "magnet" register): the last such function in AggInfo order.
        let mut aggs: Vec<&Expr> = Vec::new();
        for it in &s.elist {
            collect_aggs(&it.expr, &mut aggs);
        }
        for t in s.order_by.iter().flatten() {
            collect_aggs(&t.expr, &mut aggs);
        }
        if let Some(h) = &s.having {
            collect_aggs(h, &mut aggs);
        }
        let magnet = aggs
            .iter()
            .rev()
            .find(|e| {
                let n = e.token.to_ascii_lowercase();
                (n == "min" || n == "max") && e.list.as_ref().is_some_and(|l| l.len() == 1)
            })
            .copied();
        let mut groups: Vec<(Vec<V>, Vec<Vec<Frame>>)> = Vec::new();
        match &s.group_by {
            Some(gb) => {
                let colls: Vec<Coll> = gb
                    .iter()
                    .map(|it| Coll::from_name(self.expr_coll(&it.expr).as_deref()))
                    .collect();
                let mut keyed: Vec<(Vec<V>, Vec<Frame>)> = Vec::new();
                for c in combos {
                    let mut cx = outer.with_frames(&c);
                    let mut k = Vec::new();
                    for it in gb {
                        k.push(self.expr(&it.expr, &mut cx)?);
                    }
                    keyed.push((k, c));
                }
                let cmp = |a: &Vec<V>, b: &Vec<V>| -> Ordering {
                    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                        let c = mem_compare(x, y, colls.get(i).copied().unwrap_or(Coll::Binary));
                        if c != Ordering::Equal {
                            return c;
                        }
                    }
                    Ordering::Equal
                };
                // The sorter: groups in key order, rows of a group in input order.
                keyed.sort_by(|a, b| cmp(&a.0, &b.0));
                for (k, c) in keyed {
                    match groups.last_mut() {
                        Some((gk, rows)) if cmp(gk, &k) == Ordering::Equal => rows.push(c),
                        _ => groups.push((k, vec![c])),
                    }
                }
            }
            None => groups.push((Vec::new(), combos)),
        }
        let mut out = Vec::new();
        for (_, rows) in groups {
            // updateAccumulator: bare columns are loaded for the first row of a group (the
            // "use flag" register), or where the last min()/max() took a new best value.
            let rep = match magnet {
                Some(m) => self.magnet_row(m, outer, &rows)?,
                None => rows.first().cloned(),
            };
            let rep = rep.unwrap_or_else(|| null_frames(s));
            if !*ordered && rows.len() > 1 {
                // Bare columns and order-sensitive aggregates read rows in input order.
                let sensitive = s.elist.iter().any(|it| has_bare_column(&it.expr, s))
                    || aggs.iter().any(|e| order_sensitive(e));
                if sensitive {
                    self.mark_uncertain(
                        "a bare column or order-sensitive aggregate over rows in planner order",
                    );
                }
            }
            out.push(Group { rows, rep });
        }
        if s.group_by.is_some() {
            *ordered = true;
        }
        Ok(out)
    }

    /// The row where `min(x)`/`max(x)` last took a new best value (the first row when every
    /// value is NULL).
    fn magnet_row(
        &self,
        m: &Expr,
        outer: &Cx,
        rows: &[Vec<Frame>],
    ) -> Result<Option<Vec<Frame>>, Error> {
        let is_max = m.token.eq_ignore_ascii_case("max");
        let Some(arg) = m.list.as_ref().and_then(|l| l.first()) else {
            return Ok(rows.last().cloned());
        };
        let coll = Coll::from_name(self.expr_coll(arg).as_deref());
        let mut best: Option<V> = None;
        let mut rep: Option<Vec<Frame>> = None;
        for r in rows {
            let mut cx = outer.with_frames(r);
            if let Some(f) = m.win.as_ref().and_then(|w| w.filter.as_deref())
                && self.cond(f, &mut cx)? != Some(true)
            {
                continue;
            }
            let v = self.expr(arg, &mut cx)?;
            let take = match (&best, v.is_null()) {
                (None, _) => true,
                (Some(_), true) => false,
                (Some(b), false) => {
                    if b.is_null() {
                        true
                    } else {
                        let c = mem_compare(b, &v, coll);
                        (is_max && c == Ordering::Less) || (!is_max && c == Ordering::Greater)
                    }
                }
            };
            if take {
                if !v.is_null() || best.is_none() {
                    best = Some(v);
                }
                rep = Some(r.clone());
            }
        }
        Ok(rep.or_else(|| rows.last().cloned()))
    }

    // ------------------------------------------------------------------ windows

    /// Compute every window function of the SELECT for every base row; returns the output
    /// order of the rows.
    fn windows(
        &self,
        exprs: &[&Expr],
        base: &[(Vec<Frame>, Option<Rc<Group>>)],
        outer: &Cx,
        wins: &mut [Option<Rc<HashMap<usize, V>>>],
        ordered: &mut bool,
    ) -> Result<Vec<usize>, Error> {
        let mut maps: Vec<HashMap<usize, V>> = vec![HashMap::new(); base.len()];
        let mut last_order: Vec<usize> = (0..base.len()).collect();
        let mut defs: Vec<String> = Vec::new();
        for e in exprs {
            let Some(w) = e.win.as_deref() else { continue };
            let def = format!("{:?}{:?}", w.partition, w.order_by);
            if !defs.contains(&def) {
                defs.push(def);
            }
            let order = self.window_one(e, w, base, outer, &mut maps, ordered)?;
            last_order = order;
        }
        if defs.len() > 1 {
            *ordered = false;
        }
        for (slot, m) in wins.iter_mut().zip(maps) {
            *slot = Some(Rc::new(m));
        }
        Ok(last_order)
    }

    fn base_cx(&self, outer: &Cx, b: &(Vec<Frame>, Option<Rc<Group>>)) -> Cx {
        let mut cx = outer.with_frames(&b.0);
        cx.group = b.1.clone();
        cx
    }

    fn window_one(
        &self,
        e: &Expr,
        w: &Window,
        base: &[(Vec<Frame>, Option<Rc<Group>>)],
        outer: &Cx,
        maps: &mut [HashMap<usize, V>],
        ordered: &mut bool,
    ) -> Result<Vec<usize>, Error> {
        let key = e as *const Expr as usize;
        // Partition and order keys of each row.
        let mut rows: Vec<(Vec<V>, Vec<V>, usize)> = Vec::new();
        for (i, b) in base.iter().enumerate() {
            let mut cx = self.base_cx(outer, b);
            let mut pk = Vec::new();
            for p in w.partition.iter().flatten() {
                pk.push(self.expr(p, &mut cx)?);
            }
            let mut ok = Vec::new();
            for o in w.order_by.iter().flatten() {
                ok.push(self.expr(&o.expr, &mut cx)?);
            }
            rows.push((pk, ok, i));
        }
        let pcoll: Vec<Coll> = w
            .partition
            .iter()
            .flatten()
            .map(|p| Coll::from_name(self.expr_coll(p).as_deref()))
            .collect();
        let ospec: Vec<(Coll, bool, bool)> = w
            .order_by
            .iter()
            .flatten()
            .map(|o| {
                (
                    Coll::from_name(self.expr_coll(&o.expr).as_deref()),
                    o.desc,
                    nulls_first(o),
                )
            })
            .collect();
        let cmp_p = |a: &Vec<V>, b: &Vec<V>| -> Ordering {
            for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                let c = mem_compare(x, y, pcoll.get(i).copied().unwrap_or(Coll::Binary));
                if c != Ordering::Equal {
                    return c;
                }
            }
            Ordering::Equal
        };
        let cmp_o = |a: &Vec<V>, b: &Vec<V>| -> Ordering { sort_cmp(a, b, &ospec) };
        rows.sort_by(|a, b| cmp_p(&a.0, &b.0).then_with(|| cmp_o(&a.1, &b.1)));
        // The sorter is stable: rows that tie on (partition, order) keep the input order, which
        // is SQLite's only when the input order is certain.
        if !*ordered {
            for pair in rows.windows(2) {
                if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
                    && cmp_p(&a.0, &b.0) == Ordering::Equal
                    && cmp_o(&a.1, &b.1) == Ordering::Equal
                    && window_value_sensitive(e, w)
                {
                    self.mark_uncertain("a window function over rows the planner orders");
                }
            }
        }
        let order: Vec<usize> = rows.iter().map(|r| r.2).collect();
        // Partitions.
        let mut start = 0;
        while start < rows.len() {
            let mut end = start + 1;
            while end < rows.len()
                && rows
                    .get(start)
                    .zip(rows.get(end))
                    .is_some_and(|(a, b)| cmp_p(&a.0, &b.0) == Ordering::Equal)
            {
                end += 1;
            }
            let part: Vec<&(Vec<V>, Vec<V>, usize)> =
                rows.get(start..end).unwrap_or_default().iter().collect();
            let vals = self.window_partition(e, w, &part, base, outer, &cmp_o)?;
            for (r, v) in part.iter().zip(vals) {
                if let Some(m) = maps.get_mut(r.2) {
                    m.insert(key, v);
                }
            }
            start = end;
        }
        Ok(order)
    }

    #[allow(clippy::too_many_arguments)]
    fn window_partition(
        &self,
        e: &Expr,
        w: &Window,
        part: &[&(Vec<V>, Vec<V>, usize)],
        base: &[(Vec<Frame>, Option<Rc<Group>>)],
        outer: &Cx,
        cmp_o: &dyn Fn(&Vec<V>, &Vec<V>) -> Ordering,
    ) -> Result<Vec<V>, Error> {
        let n = part.len();
        let name = e.token.to_ascii_lowercase();
        let args = e.list.as_deref().unwrap_or_default();
        let cx_of = |k: usize| -> Option<Cx> {
            part.get(k)
                .and_then(|r| base.get(r.2))
                .map(|b| self.base_cx(outer, b))
        };
        // Peer groups (rows with equal ORDER BY keys).
        let peer_start = |k: usize| -> usize {
            let mut s = k;
            while s > 0
                && part
                    .get(s - 1)
                    .zip(part.get(k))
                    .is_some_and(|(a, b)| cmp_o(&a.1, &b.1) == Ordering::Equal)
            {
                s -= 1;
            }
            s
        };
        let peer_end = |k: usize| -> usize {
            let mut s = k + 1;
            while s < n
                && part
                    .get(s)
                    .zip(part.get(k))
                    .is_some_and(|(a, b)| cmp_o(&a.1, &b.1) == Ordering::Equal)
            {
                s += 1;
            }
            s
        };
        let has_order = w.order_by.as_ref().is_some_and(|o| !o.is_empty());
        let mut out = Vec::with_capacity(n);
        match name.as_str() {
            "row_number" => {
                for k in 0..n {
                    out.push(V::Int(k as i64 + 1));
                }
                return Ok(out);
            }
            "rank" => {
                for k in 0..n {
                    out.push(V::Int(if has_order {
                        peer_start(k) as i64 + 1
                    } else {
                        1
                    }));
                }
                return Ok(out);
            }
            "dense_rank" => {
                let mut r = 0i64;
                for k in 0..n {
                    if k == 0 || (has_order && peer_start(k) == k) {
                        r += 1;
                    }
                    out.push(V::Int(r.max(1)));
                }
                return Ok(out);
            }
            "percent_rank" => {
                for k in 0..n {
                    let rank = if has_order { peer_start(k) } else { 0 } as f64;
                    out.push(V::Real(if n > 1 { rank / (n as f64 - 1.0) } else { 0.0 }));
                }
                return Ok(out);
            }
            "cume_dist" => {
                for k in 0..n {
                    let pe = if has_order { peer_end(k) } else { n };
                    out.push(V::Real(pe as f64 / n as f64));
                }
                return Ok(out);
            }
            "ntile" => {
                let Some(mut cx) = cx_of(0) else {
                    return Ok(out);
                };
                let a = match args.first() {
                    Some(a) => self.expr(a, &mut cx)?,
                    None => V::Null,
                };
                let nb = match V::Int(a.as_int()) {
                    V::Int(i) if i > 0 => i,
                    _ => return Err(runtime("argument of ntile must be a positive integer")),
                };
                let nn = n as i64;
                let size = nn / nb;
                let large = nn % nb;
                for k in 0..nn {
                    let b = if size == 0 {
                        k + 1
                    } else if k < large * (size + 1) {
                        k / (size + 1) + 1
                    } else {
                        large + (k - large * (size + 1)) / size + 1
                    };
                    out.push(V::Int(b));
                }
                return Ok(out);
            }
            "lag" | "lead" => {
                for k in 0..n {
                    let Some(mut cx) = cx_of(k) else {
                        out.push(V::Null);
                        continue;
                    };
                    let off = match args.get(1) {
                        Some(o) => self.expr(o, &mut cx)?.as_int(),
                        None => 1,
                    };
                    let target = if name == "lag" {
                        k as i64 - off
                    } else {
                        k as i64 + off
                    };
                    if target >= 0 && (target as usize) < n {
                        let Some(mut tcx) = cx_of(target as usize) else {
                            out.push(V::Null);
                            continue;
                        };
                        out.push(match args.first() {
                            Some(a) => self.expr(a, &mut tcx)?,
                            None => V::Null,
                        });
                    } else {
                        out.push(match args.get(2) {
                            Some(d) => self.expr(d, &mut cx)?,
                            None => V::Null,
                        });
                    }
                }
                return Ok(out);
            }
            _ => {}
        }
        // Frame-based functions (aggregates, first_value, last_value, nth_value).
        for k in 0..n {
            let frame =
                self.frame_rows(w, k, part, base, outer, has_order, &peer_start, &peer_end)?;
            let mut fcx: Vec<Cx> = Vec::new();
            for &j in &frame {
                if let Some(c) = cx_of(j) {
                    fcx.push(c);
                }
            }
            let v = match name.as_str() {
                "first_value" | "last_value" | "nth_value" => {
                    let idx = if name == "first_value" {
                        Some(0usize)
                    } else if name == "last_value" {
                        fcx.len().checked_sub(1)
                    } else {
                        let Some(mut cx) = cx_of(k) else {
                            return Ok(out);
                        };
                        let nv = match args.get(1) {
                            Some(a) => self.expr(a, &mut cx)?,
                            None => V::Null,
                        };
                        let nv = match nv {
                            V::Int(i) => i,
                            V::Real(r) if r.fract() == 0.0 => r as i64,
                            _ => -1,
                        };
                        if nv <= 0 {
                            return Err(runtime(
                                "second argument to nth_value must be a positive integer",
                            ));
                        }
                        Some(nv as usize - 1)
                    };
                    match idx.and_then(|i| fcx.get_mut(i)) {
                        Some(cx) => match args.first() {
                            Some(a) => self.expr(a, cx)?,
                            None => V::Null,
                        },
                        None => V::Null,
                    }
                }
                _ => self.aggregate_over(e, &mut fcx)?,
            };
            out.push(v);
        }
        Ok(out)
    }

    /// Indexes (in the partition) of the frame of row `k`.
    #[allow(clippy::too_many_arguments)]
    fn frame_rows(
        &self,
        w: &Window,
        k: usize,
        part: &[&(Vec<V>, Vec<V>, usize)],
        base: &[(Vec<Frame>, Option<Rc<Group>>)],
        outer: &Cx,
        has_order: bool,
        peer_start: &dyn Fn(usize) -> usize,
        peer_end: &dyn Fn(usize) -> usize,
    ) -> Result<Vec<usize>, Error> {
        let n = part.len();
        if w.implicit_frame || w.frame_type == 0 || w.frame_type == tk::FILTER {
            // RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW (all rows without ORDER BY).
            let end = if has_order { peer_end(k) } else { n };
            return Ok((0..end).collect());
        }
        let cx0 = || -> Cx {
            part.get(k)
                .and_then(|r| base.get(r.2))
                .map(|b| self.base_cx(outer, b))
                .unwrap_or_default()
        };
        let offset = |e: &Option<Box<Expr>>, start: bool| -> Result<Option<V>, Error> {
            match e {
                Some(x) => {
                    let mut cx = cx0();
                    let v = self.expr(x, &mut cx)?;
                    let bad = match &v {
                        V::Int(i) => *i < 0,
                        V::Real(r) => *r < 0.0 || w.frame_type == tk::ROWS && r.fract() != 0.0,
                        _ => true,
                    };
                    if bad {
                        return Err(runtime(if start {
                            if w.frame_type == tk::RANGE {
                                "frame starting offset must be a non-negative number"
                            } else {
                                "frame starting offset must be a non-negative integer"
                            }
                        } else if w.frame_type == tk::RANGE {
                            "frame ending offset must be a non-negative number"
                        } else {
                            "frame ending offset must be a non-negative integer"
                        }));
                    }
                    Ok(Some(v))
                }
                None => Ok(None),
            }
        };
        let s_off = offset(&w.start, true)?;
        let e_off = offset(&w.end, false)?;
        let (st, en) = (w.e_start, w.e_end);
        let mut lo: i64;
        let mut hi: i64;
        match w.frame_type {
            tk::ROWS => {
                lo = match st {
                    tk::UNBOUNDED => 0,
                    tk::CURRENT => k as i64,
                    tk::PRECEDING => k as i64 - s_off.as_ref().map(V::as_int).unwrap_or(0),
                    _ => k as i64 + s_off.as_ref().map(V::as_int).unwrap_or(0),
                };
                hi = match en {
                    tk::UNBOUNDED => n as i64 - 1,
                    tk::CURRENT => k as i64,
                    tk::PRECEDING => k as i64 - e_off.as_ref().map(V::as_int).unwrap_or(0),
                    _ => k as i64 + e_off.as_ref().map(V::as_int).unwrap_or(0),
                };
            }
            tk::GROUPS => {
                // Peer-group indexes.
                let mut gid = vec![0i64; n];
                let mut g = 0i64;
                for (j, slot) in gid.iter_mut().enumerate() {
                    if j > 0 && peer_start(j) == j {
                        g += 1;
                    }
                    *slot = g;
                }
                let cur = gid.get(k).copied().unwrap_or(0);
                let glo = match st {
                    tk::UNBOUNDED => i64::MIN,
                    tk::CURRENT => cur,
                    tk::PRECEDING => cur - s_off.as_ref().map(V::as_int).unwrap_or(0),
                    _ => cur + s_off.as_ref().map(V::as_int).unwrap_or(0),
                };
                let ghi = match en {
                    tk::UNBOUNDED => i64::MAX,
                    tk::CURRENT => cur,
                    tk::PRECEDING => cur - e_off.as_ref().map(V::as_int).unwrap_or(0),
                    _ => cur + e_off.as_ref().map(V::as_int).unwrap_or(0),
                };
                lo = gid
                    .iter()
                    .position(|&x| x >= glo)
                    .map(|p| p as i64)
                    .unwrap_or(n as i64);
                hi = gid
                    .iter()
                    .rposition(|&x| x <= ghi)
                    .map(|p| p as i64)
                    .unwrap_or(-1);
            }
            _ => {
                // RANGE
                let numeric_offset = st == tk::PRECEDING
                    || st == tk::FOLLOWING
                    || en == tk::PRECEDING
                    || en == tk::FOLLOWING;
                if numeric_offset {
                    let desc = w
                        .order_by
                        .as_ref()
                        .and_then(|o| o.first())
                        .is_some_and(|o| o.desc);
                    let key = |j: usize| -> V {
                        part.get(j)
                            .and_then(|r| r.1.first().cloned())
                            .unwrap_or(V::Null)
                    };
                    let cur = key(k);
                    let bound = |kind: u8, off: &Option<V>| -> Option<V> {
                        let o = off.clone().unwrap_or(V::Int(0));
                        let towards_lower = (kind == tk::PRECEDING) != desc;
                        if cur.is_null() {
                            return None;
                        }
                        Some(if towards_lower {
                            value::arith(b'-', &cur, &o)
                        } else {
                            value::arith(b'+', &cur, &o)
                        })
                    };
                    let in_lo = |j: usize| -> bool {
                        let x = key(j);
                        match st {
                            tk::UNBOUNDED => true,
                            tk::CURRENT => peer_start(k) <= j,
                            _ => match bound(st, &s_off) {
                                None => x.is_null(),
                                Some(b) => {
                                    if x.is_null() {
                                        return false;
                                    }
                                    let c = mem_compare(&x, &b, Coll::Binary);
                                    if desc {
                                        c != Ordering::Greater
                                    } else {
                                        c != Ordering::Less
                                    }
                                }
                            },
                        }
                    };
                    let in_hi = |j: usize| -> bool {
                        let x = key(j);
                        match en {
                            tk::UNBOUNDED => true,
                            tk::CURRENT => j < peer_end(k),
                            _ => match bound(en, &e_off) {
                                None => x.is_null(),
                                Some(b) => {
                                    if x.is_null() {
                                        return false;
                                    }
                                    let c = mem_compare(&x, &b, Coll::Binary);
                                    if desc {
                                        c != Ordering::Less
                                    } else {
                                        c != Ordering::Greater
                                    }
                                }
                            },
                        }
                    };
                    let v: Vec<usize> = (0..n).filter(|&j| in_lo(j) && in_hi(j)).collect();
                    return Ok(self.exclude(w, k, v, peer_start, peer_end));
                }
                lo = match st {
                    tk::UNBOUNDED => 0,
                    _ => {
                        if has_order {
                            peer_start(k) as i64
                        } else {
                            0
                        }
                    }
                };
                hi = match en {
                    tk::UNBOUNDED => n as i64 - 1,
                    _ => {
                        if has_order {
                            peer_end(k) as i64 - 1
                        } else {
                            n as i64 - 1
                        }
                    }
                };
            }
        }
        lo = lo.max(0);
        hi = hi.min(n as i64 - 1);
        let v: Vec<usize> = if lo <= hi {
            (lo as usize..=hi as usize).collect()
        } else {
            Vec::new()
        };
        Ok(self.exclude(w, k, v, peer_start, peer_end))
    }

    fn exclude(
        &self,
        w: &Window,
        k: usize,
        v: Vec<usize>,
        peer_start: &dyn Fn(usize) -> usize,
        peer_end: &dyn Fn(usize) -> usize,
    ) -> Vec<usize> {
        match w.e_exclude {
            tk::CURRENT => v.into_iter().filter(|&j| j != k).collect(),
            tk::GROUP => {
                let (a, b) = (peer_start(k), peer_end(k));
                v.into_iter().filter(|&j| j < a || j >= b).collect()
            }
            tk::TIES => {
                let (a, b) = (peer_start(k), peer_end(k));
                v.into_iter()
                    .filter(|&j| j == k || j < a || j >= b)
                    .collect()
            }
            _ => v,
        }
    }

    // ------------------------------------------------------------------ expressions

    fn lookup(&self, cx: &Cx, cursor: i32, icol: i32) -> Result<V, Error> {
        for f in cx.frames.iter().rev() {
            if f.cursor == cursor {
                let Some(vals) = &f.vals else {
                    return Ok(V::Null);
                };
                if icol < 0 {
                    return Ok(V::Int(f.rowid));
                }
                return Ok(usize::try_from(icol)
                    .ok()
                    .and_then(|i| vals.get(i))
                    .cloned()
                    .unwrap_or(V::Null));
            }
        }
        Err(internal(format!(
            "a column of cursor {cursor} out of scope"
        )))
    }

    /// Evaluate an expression (and leave its subtype in `self.subtype`: function results and
    /// the operators that pass a value through keep one, everything else has none).
    fn expr(&self, e: &Expr, cx: &mut Cx) -> Result<V, Error> {
        let v = self.expr_inner(e, cx)?;
        // OP_Cast to TEXT (or BLOB) keeps MEM_Subtype; a numeric conversion clears it.
        if e.op == tk::CAST_E && !matches!(v, V::Text(_)) {
            self.subtype.set(0);
        }
        if !matches!(
            e.op,
            tk::FUNCTION
                | tk::AGG_FUNCTION
                | tk::COLLATE_E
                | tk::UPLUS
                | tk::CASE_E
                | tk::COLUMN
                | tk::SELECT_E
                | tk::CAST_E
        ) {
            self.subtype.set(0);
        }
        Ok(v)
    }

    fn expr_inner(&self, e: &Expr, cx: &mut Cx) -> Result<V, Error> {
        match e.op {
            tk::INTEGER => Ok(int_literal(e)),
            tk::FLOAT => Ok(V::Real(value::atof(e.token.as_bytes()).1)),
            tk::STRING => Ok(V::Text(crate::text::to_go_bytes(&e.token).into_owned())),
            tk::BLOB => {
                let hex = e
                    .token
                    .get(2..e.token.len().saturating_sub(1))
                    .unwrap_or("");
                Ok(V::Blob(
                    func::unhex_bytes(hex.as_bytes()).unwrap_or_default(),
                ))
            }
            tk::NULL => Ok(V::Null),
            tk::TRUEFALSE => Ok(V::Int(i64::from(e.token.eq_ignore_ascii_case("true")))),
            tk::COLUMN => {
                let Some(c) = e.col else {
                    return Err(Error::Internal(
                        "query evaluation: an unresolved column".into(),
                    ));
                };
                let v = self.lookup(cx, c.cursor, c.icol)?;
                // json_each/json_tree rows carry the subtype of their `value` column after
                // the declared columns (`jsonEachColumn` sets it on arrays and objects); rows
                // of a flattened subquery carry their result columns' subtypes.
                let slot = match self.st_slots.borrow().get(&c.cursor) {
                    Some(Slot::Each) if c.icol == 1 => Some(json::EACH_SUBTYPE_SLOT),
                    Some(Slot::After(n)) => usize::try_from(c.icol).ok().map(|i| n + i),
                    _ => None,
                };
                let st = slot
                    .and_then(|k| {
                        cx.frames
                            .iter()
                            .rev()
                            .find(|f| f.cursor == c.cursor)
                            .and_then(|f| f.vals.as_ref())
                            .and_then(|v| v.get(k).cloned())
                    })
                    .map(|x| x.as_int() as u8)
                    .unwrap_or(0);
                self.subtype.set(st);
                Ok(v)
            }
            tk::COLLATE_E | tk::UPLUS => match &e.left {
                Some(l) => self.expr(l, cx),
                None => Ok(V::Null),
            },
            tk::UMINUS => {
                let v = match &e.left {
                    Some(l) => {
                        if l.op == tk::INTEGER {
                            // -9223372036854775808 is an integer literal.
                            if let Ok(i) = format!("-{}", l.token).parse::<i64>() {
                                return Ok(V::Int(i));
                            }
                        }
                        self.expr(l, cx)?
                    }
                    None => V::Null,
                };
                Ok(value::arith(b'-', &V::Int(0), &v))
            }
            tk::BITNOT => {
                let v = self.operand(&e.left, cx)?;
                Ok(if v.is_null() {
                    V::Null
                } else {
                    V::Int(!v.as_int())
                })
            }
            tk::NOT => {
                let v = self.operand(&e.left, cx)?;
                Ok(match v.truth() {
                    None => V::Null,
                    Some(b) => V::Int(i64::from(!b)),
                })
            }
            tk::ISNULL | tk::NOTNULL => {
                let v = self.operand(&e.left, cx)?;
                Ok(V::Int(i64::from(v.is_null() == (e.op == tk::ISNULL))))
            }
            tk::AND | tk::OR => {
                // exprCodeTargetAndOr: both operands are computed, except that an operand with
                // a subquery is computed second and skipped when the first decides; a constant
                // operand simplifies the expression (sqlite3ExprSimplifiedAndOr).
                let (Some(l), Some(r)) = (e.left.as_deref(), e.right.as_deref()) else {
                    return Ok(V::Null);
                };
                let is_and = e.op == tk::AND;
                let truth = |v: Option<bool>| match v {
                    None => V::Null,
                    Some(b) => V::Int(i64::from(b)),
                };
                if let Some(x) = simplified_and_or(e) {
                    return Ok(truth(self.expr(x, cx)?.truth()));
                }
                let decides = |v: Option<bool>| v == Some(!is_and);
                let (first, second) = if has_subquery(l) && !has_subquery(r) {
                    (r, l)
                } else {
                    (l, r)
                };
                let a = self.expr(first, cx)?.truth();
                if has_subquery(second) && decides(a) {
                    return Ok(V::Int(i64::from(!is_and)));
                }
                let b = self.expr(second, cx)?.truth();
                Ok(truth(and_or(is_and, a, b)))
            }
            tk::PLUS | tk::MINUS | tk::STAR | tk::SLASH | tk::REM => {
                let a = self.operand(&e.left, cx)?;
                let b = self.operand(&e.right, cx)?;
                let op = match e.op {
                    tk::PLUS => b'+',
                    tk::MINUS => b'-',
                    tk::STAR => b'*',
                    tk::SLASH => b'/',
                    _ => b'%',
                };
                Ok(value::arith(op, &a, &b))
            }
            tk::CONCAT => {
                let a = self.operand(&e.left, cx)?;
                let b = self.operand(&e.right, cx)?;
                match (a.as_text(), b.as_text()) {
                    (Some(mut x), Some(y)) => {
                        x.extend(y);
                        func::check_size(x.len())?;
                        Ok(V::Text(x))
                    }
                    _ => Ok(V::Null),
                }
            }
            tk::BITAND | tk::BITOR | tk::LSHIFT | tk::RSHIFT => {
                let a = self.operand(&e.left, cx)?;
                let b = self.operand(&e.right, cx)?;
                if a.is_null() || b.is_null() {
                    return Ok(V::Null);
                }
                let (x, y) = (a.as_int(), b.as_int());
                Ok(V::Int(match e.op {
                    tk::BITAND => x & y,
                    tk::BITOR => x | y,
                    _ => {
                        let (mut op, mut sh) = (e.op, y);
                        if sh < 0 {
                            op = if op == tk::LSHIFT {
                                tk::RSHIFT
                            } else {
                                tk::LSHIFT
                            };
                            sh = if sh > -64 { -sh } else { 64 };
                        }
                        if sh >= 64 {
                            if op == tk::LSHIFT || x >= 0 { 0 } else { -1 }
                        } else if op == tk::LSHIFT {
                            ((x as u64) << sh) as i64
                        } else {
                            x >> sh
                        }
                    }
                }))
            }
            tk::EQ | tk::NE | tk::LT | tk::LE | tk::GT | tk::GE | tk::IS | tk::ISNOT => {
                self.comparison(e, cx)
            }
            tk::TRUTH => {
                let v = self.operand(&e.left, cx)?;
                let want_true = e.right.as_ref().is_some_and(|r| {
                    let r = skip_collate(r);
                    r.token.eq_ignore_ascii_case("true")
                });
                let is = match v.truth() {
                    None => false,
                    Some(b) => b == want_true,
                };
                Ok(V::Int(i64::from(if e.op2 == tk::IS { is } else { !is })))
            }
            tk::BETWEEN_E => {
                let list = e.list.as_deref().unwrap_or_default();
                let (Some(a), Some(b), Some(x)) = (list.first(), list.get(1), e.left.as_deref())
                else {
                    return Ok(V::Null);
                };
                if x.op == tk::VECTOR || is_vector_select(x) {
                    // `x BETWEEN a AND b` is `x>=a AND x<=b` over row values.
                    let ge = self
                        .vector_compare(&Expr::new(tk::GE, ""), x, a, cx)?
                        .truth();
                    let le = self
                        .vector_compare(&Expr::new(tk::LE, ""), x, b, cx)?
                        .truth();
                    return Ok(match and_or(true, ge, le) {
                        None => V::Null,
                        Some(v) => V::Int(i64::from(v)),
                    });
                }
                // exprCodeBetween in a value context: x once, then both comparisons.
                let xv = self.expr(x, cx)?;
                let av = self.expr(a, cx)?;
                let ge = self.compare_values(x, a, &xv, &av, |o| o != Ordering::Less);
                let bv = self.expr(b, cx)?;
                let le = self.compare_values(x, b, &xv, &bv, |o| o != Ordering::Greater);
                Ok(match and_or(true, ge, le) {
                    None => V::Null,
                    Some(v) => V::Int(i64::from(v)),
                })
            }
            tk::IN_E => self.in_expr(e, cx),
            tk::EXISTS_E => {
                let Some(s) = &e.select else {
                    return Ok(V::Null);
                };
                if s.limit.is_none() {
                    self.limit_one.borrow_mut().insert(flatten::ptr(s));
                }
                let r = self.subquery(s, cx)?;
                Ok(V::Int(i64::from(!r.rows.is_empty())))
            }
            tk::SELECT_E => {
                let Some(s) = &e.select else {
                    return Ok(V::Null);
                };
                // sqlite3CodeSubselect (SRT_Mem): the value keeps its subtype unless the
                // expression could produce one itself (then OP_ClrSubtype). A compound other
                // than UNION ALL or a DISTINCT goes through an ephemeral table.
                let keeps = s
                    .elist
                    .first()
                    .is_some_and(|it| !flatten::can_return_subtype(&it.expr))
                    && !self
                        .plan
                        .borrow()
                        .as_ref()
                        .is_some_and(|p| p.sorted.contains(&flatten::ptr(s)))
                    && flatten::arms(s)
                        .iter()
                        .all(|a| !a.distinct && a.flags & sf::DISTINCT == 0)
                    && (flatten::arms(s).iter().skip(1).all(|a| a.op == tk::ALL)
                        || (s.op == tk::UNION
                            && s.order_by.is_none()
                            && s.offset.is_none()
                            && s.limit.as_ref().is_none_or(is_int_one)
                            && flatten::arms(s)
                                .iter()
                                .skip(1)
                                .all(|a| a.op == tk::ALL || a.op == tk::UNION)));
                let ncol = s.elist.len();
                if ncol != 1 {
                    return Err(runtime(format!(
                        "sub-select returns {ncol} columns - expected 1"
                    )));
                }
                if s.limit.is_none() {
                    self.limit_one.borrow_mut().insert(flatten::ptr(s));
                }
                if keeps {
                    self.want_subtypes(s, true);
                }
                let r = self.subquery(s, cx)?;
                if r.rows.len() > 1 && !r.ordered {
                    let first = r.rows.first().map(|x| x.get(..ncol));
                    if r.rows.iter().any(|x| Some(x.get(..ncol)) != first) {
                        self.mark_uncertain("a scalar subquery over rows in planner order");
                    }
                }
                let row = r.rows.into_iter().next();
                let st = if keeps {
                    row.as_ref()
                        .and_then(|x| x.get(ncol))
                        .map(|x| x.as_int() as u8)
                        .unwrap_or(0)
                } else {
                    0
                };
                let v = row.and_then(|x| x.into_iter().next()).unwrap_or(V::Null);
                self.subtype.set(st);
                Ok(v)
            }
            tk::CASE_E => {
                let list = e.list.as_deref().unwrap_or_default();
                let base = match &e.left {
                    Some(b) => Some((b.as_ref(), self.expr(b, cx)?)),
                    None => None,
                };
                let mut i = 0;
                while i + 1 < list.len() {
                    let (Some(w), Some(t)) = (list.get(i), list.get(i + 1)) else {
                        break;
                    };
                    let hit = match &base {
                        Some((bx, bv)) => {
                            let wv = self.expr(w, cx)?;
                            self.compare_values(bx, w, bv, &wv, |o| o == Ordering::Equal)
                                == Some(true)
                        }
                        None => self.cond(w, cx)? == Some(true),
                    };
                    if hit {
                        return self.expr(t, cx);
                    }
                    i += 2;
                }
                if list.len() % 2 == 1
                    && let Some(el) = list.last()
                {
                    return self.expr(el, cx);
                }
                Ok(V::Null)
            }
            tk::CAST_E => {
                let v = self.operand(&e.left, cx)?;
                Ok(value::cast(&v, affinity_type(&e.token)))
            }
            tk::VECTOR => Err(runtime("row value misused")),
            tk::FUNCTION | tk::AGG_FUNCTION => self.function(e, cx),
            tk::RAISE_E => Err(runtime("RAISE() may only be used within a trigger-program")),
            tk::VARIABLE => Ok(V::Null),
            _ => Err(internal(format!("expression operator {}", e.op))),
        }
    }

    /// Whether a condition holds as jump code evaluates it (WHERE and ON terms, HAVING,
    /// CASE WHEN, FILTER: `sqlite3ExprIfFalse(.., SQLITE_JUMPIFNULL)`).
    fn cond(&self, e: &Expr, cx: &mut Cx) -> Result<Option<bool>, Error> {
        Ok(Some(!self.if_false(e, cx, true)?))
    }

    /// `sqlite3ExprIfFalse`: whether the jump is taken (the condition is false, or NULL when
    /// `jump_if_null`); AND, OR and BETWEEN stop as soon as the jump is decided, computing an
    /// operand with a subquery last.
    fn if_false(&self, e: &Expr, cx: &mut Cx, jump_if_null: bool) -> Result<bool, Error> {
        match e.op {
            tk::AND | tk::OR => {
                let (Some(l), Some(r)) = (e.left.as_deref(), e.right.as_deref()) else {
                    return Ok(jump_if_null);
                };
                let (first, second) = if has_subquery(l) && !has_subquery(r) {
                    (r, l)
                } else {
                    (l, r)
                };
                if e.op == tk::AND {
                    Ok(self.if_false(first, cx, jump_if_null)?
                        || self.if_false(second, cx, jump_if_null)?)
                } else {
                    Ok(!self.if_true(first, cx, !jump_if_null)?
                        && self.if_false(second, cx, jump_if_null)?)
                }
            }
            tk::NOT => match e.left.as_deref() {
                Some(x) => self.if_true(x, cx, jump_if_null),
                None => Ok(jump_if_null),
            },
            tk::BETWEEN_E => {
                let Some((ge, le)) = self.between_parts(e, cx, Some((false, jump_if_null)))? else {
                    return Ok(true);
                };
                let jumps = |v: Option<bool>| v == Some(false) || (v.is_none() && jump_if_null);
                Ok(jumps(ge) || jumps(le))
            }
            _ => {
                let v = self.expr(e, cx)?.truth();
                Ok(v == Some(false) || (v.is_none() && jump_if_null))
            }
        }
    }

    /// `sqlite3ExprIfTrue`: whether the jump is taken (the condition is true, or NULL when
    /// `jump_if_null`).
    fn if_true(&self, e: &Expr, cx: &mut Cx, jump_if_null: bool) -> Result<bool, Error> {
        match e.op {
            tk::AND | tk::OR => {
                let (Some(l), Some(r)) = (e.left.as_deref(), e.right.as_deref()) else {
                    return Ok(jump_if_null);
                };
                let (first, second) = if has_subquery(l) && !has_subquery(r) {
                    (r, l)
                } else {
                    (l, r)
                };
                if e.op == tk::AND {
                    Ok(!self.if_false(first, cx, !jump_if_null)?
                        && self.if_true(second, cx, jump_if_null)?)
                } else {
                    Ok(self.if_true(first, cx, jump_if_null)?
                        || self.if_true(second, cx, jump_if_null)?)
                }
            }
            tk::NOT => match e.left.as_deref() {
                Some(x) => self.if_false(x, cx, jump_if_null),
                None => Ok(jump_if_null),
            },
            tk::BETWEEN_E => {
                let Some((ge, le)) = self.between_parts(e, cx, Some((true, jump_if_null)))? else {
                    return Ok(false);
                };
                Ok(and_or(true, ge, le) == Some(true)
                    || (and_or(true, ge, le).is_none() && jump_if_null))
            }
            _ => {
                let v = self.expr(e, cx)?.truth();
                Ok(v == Some(true) || (v.is_none() && jump_if_null))
            }
        }
    }

    /// `exprCodeBetween`: x once, then `x >= a` and `x <= b`. In jump code (`jump` =
    /// (if_true, jump_if_null)) the second comparison is skipped once the first decides.
    fn between_parts(
        &self,
        e: &Expr,
        cx: &mut Cx,
        jump: Option<(bool, bool)>,
    ) -> Result<Option<BetweenParts>, Error> {
        let list = e.list.as_deref().unwrap_or_default();
        let (Some(a), Some(b), Some(x)) = (list.first(), list.get(1), e.left.as_deref()) else {
            return Ok(None);
        };
        if x.op == tk::VECTOR || is_vector_select(x) {
            let ge = self
                .vector_compare(&Expr::new(tk::GE, ""), x, a, cx)?
                .truth();
            let le = self
                .vector_compare(&Expr::new(tk::LE, ""), x, b, cx)?
                .truth();
            return Ok(Some((ge, le)));
        }
        let xv = self.expr(x, cx)?;
        let av = self.expr(a, cx)?;
        let ge = self.compare_values(x, a, &xv, &av, |o| o != Ordering::Less);
        if let Some((is_true, jin)) = jump {
            // IfFalse(AND): the first operand's jump ends it; IfTrue(AND): the first
            // operand being false (IfFalse with the opposite NULL rule) ends it.
            let first_decides = if is_true {
                ge == Some(false) || (ge.is_none() && !jin)
            } else {
                ge == Some(false) || (ge.is_none() && jin)
            };
            if first_decides {
                return Ok(Some((ge, Some(true))));
            }
        }
        let bv = self.expr(b, cx)?;
        let le = self.compare_values(x, b, &xv, &bv, |o| o != Ordering::Greater);
        Ok(Some((ge, le)))
    }

    fn operand(&self, e: &Option<Box<Expr>>, cx: &mut Cx) -> Result<V, Error> {
        match e {
            Some(x) => self.expr(x, cx),
            None => Ok(V::Null),
        }
    }

    fn subquery(&self, s: &Select, cx: &Cx) -> Result<Rows, Error> {
        let inner = Cx {
            frames: cx.frames.clone(),
            group: None,
            win: None,
        };
        self.select_in(s, &inner)
    }

    /// The comparison affinity and collation of `l op r` (`binaryCompareP5`,
    /// `sqlite3BinaryCompareCollSeq`).
    fn cmp_params(&self, l: &Expr, r: &Expr) -> (u8, Coll) {
        let aff = compare_affinity(self.expr_affinity(r), self.expr_affinity(l));
        let coll = if l.has(ep::COLLATE) {
            self.expr_coll(l)
        } else if r.has(ep::COLLATE) {
            self.expr_coll(r)
        } else {
            self.expr_coll(l).or_else(|| self.expr_coll(r))
        };
        (aff, Coll::from_name(coll.as_deref()))
    }

    fn compare_values(
        &self,
        l: &Expr,
        r: &Expr,
        lv: &V,
        rv: &V,
        pred: impl Fn(Ordering) -> bool,
    ) -> Option<bool> {
        let (aff, coll) = self.cmp_params(l, r);
        compare_with_affinity(lv, rv, aff, coll).map(pred)
    }

    fn comparison(&self, e: &Expr, cx: &mut Cx) -> Result<V, Error> {
        let (Some(l), Some(r)) = (e.left.as_deref(), e.right.as_deref()) else {
            return Ok(V::Null);
        };
        let pred = |o: Ordering| match e.op {
            tk::EQ | tk::IS => o == Ordering::Equal,
            tk::NE | tk::ISNOT => o != Ordering::Equal,
            tk::LT => o == Ordering::Less,
            tk::LE => o != Ordering::Greater,
            tk::GT => o == Ordering::Greater,
            _ => o != Ordering::Less,
        };
        if l.op == tk::VECTOR || r.op == tk::VECTOR || is_vector_select(l) || is_vector_select(r) {
            return self.vector_compare(e, l, r, cx);
        }
        let lv = self.expr(l, cx)?;
        let rv = self.expr(r, cx)?;
        if e.op == tk::IS || e.op == tk::ISNOT {
            match (lv.is_null(), rv.is_null()) {
                (true, true) => return Ok(V::Int(i64::from(e.op == tk::IS))),
                (true, false) | (false, true) => return Ok(V::Int(i64::from(e.op == tk::ISNOT))),
                _ => {}
            }
        }
        Ok(match self.compare_values(l, r, &lv, &rv, pred) {
            None => V::Null,
            Some(b) => V::Int(i64::from(b)),
        })
    }

    /// The elements of a row value (a vector or a subquery's first row).
    fn vector_values(&self, e: &Expr, cx: &mut Cx) -> Result<(Vec<V>, Vec<Expr>), Error> {
        if e.op == tk::VECTOR {
            let list = e.list.as_deref().unwrap_or_default();
            let mut v = Vec::new();
            for x in list {
                v.push(self.expr(x, cx)?);
            }
            return Ok((v, list.to_vec()));
        }
        if let Some(s) = &e.select {
            let r = self.subquery(s, cx)?;
            if r.rows.len() > 1 && !r.ordered {
                self.mark_uncertain("a row-value subquery over rows in planner order");
            }
            let exprs: Vec<Expr> = s.elist.iter().map(|it| it.expr.clone()).collect();
            let row = r
                .rows
                .into_iter()
                .next()
                .unwrap_or_else(|| vec![V::Null; exprs.len()]);
            return Ok((row, exprs));
        }
        Ok((vec![self.expr(e, cx)?], vec![e.clone()]))
    }

    fn vector_compare(&self, e: &Expr, l: &Expr, r: &Expr, cx: &mut Cx) -> Result<V, Error> {
        let (lv, le) = self.vector_values(l, cx)?;
        let (rv, re) = self.vector_values(r, cx)?;
        if lv.len() != rv.len() {
            return Err(runtime("row value misused"));
        }
        let n = lv.len();
        let is_eq = matches!(e.op, tk::EQ | tk::NE | tk::IS | tk::ISNOT);
        let mut saw_null = false;
        for i in 0..n {
            let (Some(a), Some(b), Some(ax), Some(bx)) =
                (lv.get(i), rv.get(i), le.get(i), re.get(i))
            else {
                break;
            };
            let (aff, coll) = self.cmp_params(ax, bx);
            let c = if (e.op == tk::IS || e.op == tk::ISNOT) && (a.is_null() || b.is_null()) {
                if a.is_null() && b.is_null() {
                    Some(Ordering::Equal)
                } else {
                    Some(Ordering::Less)
                }
            } else {
                compare_with_affinity(a, b, aff, coll)
            };
            match c {
                None => {
                    if is_eq {
                        saw_null = true;
                        continue;
                    }
                    return Ok(V::Null);
                }
                Some(Ordering::Equal) => continue,
                Some(o) => {
                    if is_eq {
                        return Ok(V::Int(i64::from(matches!(e.op, tk::NE | tk::ISNOT))));
                    }
                    let res = match e.op {
                        tk::LT | tk::LE => o == Ordering::Less,
                        _ => o == Ordering::Greater,
                    };
                    return Ok(V::Int(i64::from(res)));
                }
            }
        }
        if saw_null {
            return Ok(V::Null);
        }
        Ok(V::Int(i64::from(matches!(
            e.op,
            tk::EQ | tk::IS | tk::LE | tk::GE
        ))))
    }

    fn in_expr(&self, e: &Expr, cx: &mut Cx) -> Result<V, Error> {
        let Some(l) = e.left.as_deref() else {
            return Ok(V::Null);
        };
        if l.op == tk::VECTOR || is_vector_select(l) {
            let (lv, le) = self.vector_values(l, cx)?;
            let Some(s) = &e.select else {
                return Err(runtime("row value misused"));
            };
            let r = self.subquery(s, cx)?;
            let mut saw_null = lv.iter().any(V::is_null) && !r.rows.is_empty();
            for row in &r.rows {
                let mut all = true;
                let mut null = false;
                for (i, (a, b)) in lv.iter().zip(row.iter()).enumerate() {
                    let ax = le.get(i).cloned().unwrap_or_default();
                    let bx = s.elist.get(i).map(|it| it.expr.clone()).unwrap_or_default();
                    let aff = compare_affinity(self.expr_affinity(&bx), self.expr_affinity(&ax));
                    let (_, coll) = self.cmp_params(&ax, &bx);
                    match compare_with_affinity(a, b, aff, coll) {
                        None => null = true,
                        Some(Ordering::Equal) => {}
                        Some(_) => all = false,
                    }
                }
                if all && !null {
                    return Ok(V::Int(1));
                }
                if all && null {
                    saw_null = true;
                }
            }
            return Ok(if saw_null { V::Null } else { V::Int(0) });
        }
        let lv = self.expr(l, cx)?;
        let laff = self.expr_affinity(l);
        let mut values: Vec<(V, u8, Coll)> = Vec::new();
        if let Some(s) = &e.select {
            let r = self.subquery(s, cx)?;
            let rx = s
                .elist
                .first()
                .map(|it| it.expr.clone())
                .unwrap_or_default();
            let aff = compare_affinity(self.expr_affinity(&rx), laff);
            let (_, coll) = self.cmp_params(l, &rx);
            for row in r.rows {
                values.push((row.into_iter().next().unwrap_or(V::Null), aff, coll));
            }
        } else {
            let coll = Coll::from_name(self.expr_coll(l).as_deref());
            for x in e.list.as_deref().unwrap_or_default() {
                values.push((self.expr(x, cx)?, laff, coll));
            }
        }
        if values.is_empty() {
            return Ok(V::Int(0));
        }
        if lv.is_null() {
            return Ok(V::Null);
        }
        let mut saw_null = false;
        for (v, aff, coll) in &values {
            match compare_with_affinity(&lv, v, *aff, *coll) {
                Some(Ordering::Equal) => return Ok(V::Int(1)),
                None => saw_null = true,
                _ => {}
            }
        }
        Ok(if saw_null { V::Null } else { V::Int(0) })
    }

    fn function(&self, e: &Expr, cx: &mut Cx) -> Result<V, Error> {
        if e.has(ep::WIN_FUNC) && e.win.as_ref().is_some_and(|w| w.frame_type != tk::FILTER) {
            let key = e as *const Expr as usize;
            // Window results come back from the window's ephemeral table: no subtype.
            self.subtype.set(0);
            return match cx.win.as_ref().and_then(|m| m.get(&key)) {
                Some(v) => Ok(v.clone()),
                None => Err(internal("a window function outside its SELECT")),
            };
        }
        let name = e.token.to_ascii_lowercase();
        let args = e.list.as_deref().unwrap_or_default();
        if e.op == tk::AGG_FUNCTION {
            let Some(g) = cx.group.clone() else {
                return Err(internal("an aggregate outside its SELECT"));
            };
            let mut cxs: Vec<Cx> = g
                .rows
                .iter()
                .map(|r| {
                    let mut c = Cx {
                        frames: cx.frames.clone(),
                        group: None,
                        win: None,
                    };
                    // Replace the group's representative frames by this row's.
                    let n = c.frames.len().saturating_sub(g.rep.len());
                    c.frames.truncate(n);
                    c.frames.extend(r.iter().cloned());
                    c
                })
                .collect();
            return self.aggregate_over(e, &mut cxs);
        }
        // Lazily evaluated functions.
        match name.as_str() {
            "coalesce" | "ifnull" => {
                for a in args {
                    let v = self.expr(a, cx)?;
                    if !v.is_null() {
                        return Ok(v);
                    }
                }
                return Ok(V::Null);
            }
            "iif" | "if" => {
                let mut i = 0;
                while i + 1 < args.len() {
                    if let (Some(c), Some(v)) = (args.get(i), args.get(i + 1))
                        && self.cond(c, cx)? == Some(true)
                    {
                        return self.expr(v, cx);
                    }
                    i += 2;
                }
                if args.len() % 2 == 1
                    && let Some(el) = args.last()
                {
                    return self.expr(el, cx);
                }
                return Ok(V::Null);
            }
            "likely" | "unlikely" | "likelihood" => {
                return match args.first() {
                    Some(a) => self.expr(a, cx),
                    None => Ok(V::Null),
                };
            }
            _ => {}
        }
        let mut vals = Vec::with_capacity(args.len());
        let mut subs = Vec::with_capacity(args.len());
        for a in args {
            vals.push(self.expr(a, cx)?);
            subs.push(self.subtype.get());
        }
        let jname: &str = &name;
        if jname.starts_with("json") || jname == "->" || jname == "->>" {
            let jargs: Vec<json::Arg> = vals
                .iter()
                .zip(subs.iter())
                .map(|(v, s)| json::Arg {
                    v: v.clone(),
                    subtype: *s,
                })
                .collect();
            if let Some(r) = json::scalar(jname, &jargs) {
                let (v, st) = r?;
                self.subtype.set(st);
                return Ok(v);
            }
        }
        self.subtype.set(0);
        if name == "subtype" {
            return Ok(V::Int(i64::from(subs.first().copied().unwrap_or(0))));
        }
        // Functions that need the collation of their arguments.
        let coll = || -> Coll {
            for a in args {
                if let Some(c) = self.expr_coll(a) {
                    return Coll::from_name(Some(&c));
                }
            }
            Coll::Binary
        };
        let r = func::scalar(self, &name, &vals, e.has(ep::INFIX_FUNC), coll)?;
        // nullif() and the scalar min()/max() return an argument (`sqlite3_result_value`
        // copies its subtype).
        let from = match name.as_str() {
            "nullif" if !r.is_null() => Some(0),
            "max" | "min" if !vals.iter().any(V::is_null) => {
                let c = coll();
                let mut best = 0usize;
                for i in 1..vals.len() {
                    let (Some(b), Some(x)) = (vals.get(best), vals.get(i)) else {
                        break;
                    };
                    let o = mem_compare(b, x, c);
                    if (name == "min" && o != Ordering::Less)
                        || (name == "max" && o == Ordering::Less)
                    {
                        best = i;
                    }
                }
                Some(best)
            }
            _ => None,
        };
        self.subtype
            .set(from.and_then(|i| subs.get(i).copied()).unwrap_or(0));
        Ok(r)
    }

    /// An aggregate over the rows of `cxs` (one context per row).
    fn aggregate_over(&self, e: &Expr, cxs: &mut [Cx]) -> Result<V, Error> {
        let name = e.token.to_ascii_lowercase();
        let args = e.list.as_deref().unwrap_or_default();
        let filter = e.win.as_ref().and_then(|w| w.filter.as_deref());
        // (ORDER BY keys, arguments, the arguments' subtypes)
        let mut rows: Vec<(Vec<V>, Vec<V>, Vec<u8>)> = Vec::new();
        for cx in cxs.iter_mut() {
            if let Some(f) = filter
                && self.cond(f, cx)? != Some(true)
            {
                continue;
            }
            let mut a = Vec::with_capacity(args.len());
            let mut st = Vec::with_capacity(args.len());
            for x in args {
                a.push(self.expr(x, cx)?);
                st.push(self.subtype.get());
            }
            let mut k = Vec::new();
            for o in e.agg_order.iter().flatten() {
                k.push(self.expr(&o.expr, cx)?);
            }
            rows.push((k, a, st));
        }
        if let Some(ob) = &e.agg_order {
            let specs: Vec<(Coll, bool, bool)> = ob
                .iter()
                .map(|o| {
                    (
                        Coll::from_name(self.expr_coll(&o.expr).as_deref()),
                        o.desc,
                        nulls_first(o),
                    )
                })
                .collect();
            rows.sort_by(|a, b| sort_cmp(&a.0, &b.0, &specs));
        }
        let coll = args
            .iter()
            .find_map(|a| self.expr_coll(a))
            .map(|c| Coll::from_name(Some(&c)))
            .unwrap_or(Coll::Binary);
        let mut argrows: Vec<(Vec<V>, Vec<u8>)> =
            rows.into_iter().map(|(_, a, s)| (a, s)).collect();
        if e.has(ep::DISTINCT) {
            let mut kept: Vec<(Vec<V>, Vec<u8>)> = Vec::new();
            for a in argrows {
                if a.0.first().is_some_and(V::is_null) && name != "count" {
                    kept.push(a);
                    continue;
                }
                if !kept.iter().any(|k| {
                    k.0.first()
                        .zip(a.0.first())
                        .is_some_and(|(x, y)| mem_compare(x, y, coll) == Ordering::Equal)
                }) {
                    kept.push(a);
                }
            }
            argrows = kept;
        }
        let jrows: Vec<Vec<json::Arg>> = argrows
            .iter()
            .map(|(a, s)| {
                a.iter()
                    .zip(s.iter())
                    .map(|(v, st)| json::Arg {
                        v: v.clone(),
                        subtype: *st,
                    })
                    .collect()
            })
            .collect();
        if let Some(r) = json::aggregate(&name, &jrows) {
            let (v, st) = r?;
            self.subtype.set(st);
            return Ok(v);
        }
        // min()/max() keep the chosen row's value with its subtype (minMaxFinalize:
        // sqlite3_result_value).
        let mut st = 0u8;
        if matches!(name.as_str(), "min" | "max") && args.len() == 1 {
            let mut best: Option<(&V, u8)> = None;
            for (a, s) in &argrows {
                let Some(v) = a.first() else { continue };
                if v.is_null() {
                    continue;
                }
                let take = match best {
                    None => true,
                    Some((b, _)) => {
                        let c = mem_compare(b, v, coll);
                        if name == "max" {
                            c == Ordering::Less
                        } else {
                            c == Ordering::Greater
                        }
                    }
                };
                if take {
                    best = Some((v, s.first().copied().unwrap_or(0)));
                }
            }
            st = best.map(|b| b.1).unwrap_or(0);
        }
        let plain: Vec<Vec<V>> = argrows.into_iter().map(|(a, _)| a).collect();
        let r = func::aggregate(&name, args.len(), &plain, coll);
        self.subtype.set(st);
        r
    }

    // ------------------------------------------------------------------ affinity / collation

    /// `sqlite3ExprAffinity` (0 when none).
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
            _ => {
                if e.aff == AFF_DEFER {
                    0
                } else {
                    e.aff
                }
            }
        }
    }

    /// An explicit COLLATE at the top of a term.
    fn explicit_coll(&self, e: &Expr) -> Option<Coll> {
        if e.has(ep::COLLATE) {
            self.expr_coll(e).map(|c| Coll::from_name(Some(&c)))
        } else {
            None
        }
    }

    /// `sqlite3ExprCollSeq` (the collation name, None for the default).
    fn expr_coll(&self, e: &Expr) -> Option<String> {
        let mut p = e;
        loop {
            match p.op {
                tk::COLUMN => {
                    let c = p.col?;
                    if c.icol < 0 {
                        return None;
                    }
                    return self
                        .tab(c.table)
                        .and_then(|t| usize::try_from(c.icol).ok().and_then(|k| t.cols.get(k)))
                        .and_then(|col| col.coll.clone());
                }
                tk::CAST_E | tk::UPLUS => p = p.left.as_deref()?,
                tk::VECTOR => p = p.list.as_ref()?.first()?,
                tk::FUNCTION if p.aff == AFF_DEFER => p = p.list.as_ref()?.first()?,
                tk::COLLATE_E => return Some(p.token.clone()),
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
}

fn restore(map: &RefCell<HashMap<i32, Vec<SrcRow>>>, cursor: i32, prev: Option<Vec<SrcRow>>) {
    let mut m = map.borrow_mut();
    match prev {
        Some(p) => {
            m.insert(cursor, p);
        }
        None => {
            m.remove(&cursor);
        }
    }
}

/// `sqlite3ExprIsInteger(e) && value == 1`.
fn is_int_one(e: &Expr) -> bool {
    match e.op {
        tk::INTEGER => matches!(int_literal(e), V::Int(1)),
        tk::UPLUS => e.left.as_deref().is_some_and(is_int_one),
        _ => false,
    }
}

fn int_literal(e: &Expr) -> V {
    if e.has(ep::INT_VALUE) {
        return V::Int(i64::from(e.ival));
    }
    let t = e.token.as_str();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return V::Int(u64::from_str_radix(h, 16).map(|u| u as i64).unwrap_or(0));
    }
    match t.parse::<i64>() {
        Ok(i) => V::Int(i),
        Err(_) => V::Real(value::atof(t.as_bytes()).1),
    }
}

fn skip_collate(mut e: &Expr) -> &Expr {
    while e.op == tk::COLLATE_E {
        match e.left.as_deref() {
            Some(l) => e = l,
            None => break,
        }
    }
    e
}

fn is_vector_select(e: &Expr) -> bool {
    e.op == tk::SELECT_E && e.select.as_ref().is_some_and(|s| s.elist.len() > 1)
}

fn nulls_first(t: &SortItem) -> bool {
    // ASC: NULLs first unless NULLS LAST; DESC: NULLs last unless NULLS FIRST.
    if t.bignull { t.desc } else { !t.desc }
}

fn sort_cmp(a: &[V], b: &[V], specs: &[(Coll, bool, bool)]) -> Ordering {
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        let (coll, desc, nf) = specs.get(i).copied().unwrap_or((Coll::Binary, false, true));
        let c = match (x.is_null(), y.is_null()) {
            (true, true) => Ordering::Equal,
            (true, false) => {
                if nf {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (false, true) => {
                if nf {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            _ => {
                let c = mem_compare(x, y, coll);
                if desc { c.reverse() } else { c }
            }
        };
        if c != Ordering::Equal {
            return c;
        }
    }
    Ordering::Equal
}

/// Split a WHERE clause into ON terms of outer joins (by the cursor of their right table) and
/// the other terms.
fn split_where<'e>(e: &'e Expr, on: &mut HashMap<i32, Vec<&'e Expr>>, rest: &mut Vec<&'e Expr>) {
    if e.has(ep::OUTER_ON) {
        on.entry(e.join_cursor).or_default().push(e);
        return;
    }
    if e.op == tk::AND
        && let (Some(l), Some(r)) = (e.left.as_deref(), e.right.as_deref())
    {
        split_where(l, on, rest);
        split_where(r, on, rest);
        return;
    }
    rest.push(e);
}

fn is_recursive_cte(s: &Select) -> bool {
    s.flags & sf::RECURSIVE != 0 || chain_has_recursive(s)
}

fn chain_has_recursive(s: &Select) -> bool {
    let mut p = Some(s);
    while let Some(x) = p {
        if x.flags & sf::RECURSIVE != 0 {
            return true;
        }
        p = x.prior.as_deref();
    }
    false
}

/// NULL rows for every cursor of a SELECT's FROM clause.
fn null_frames(s: &Select) -> Vec<Frame> {
    s.src
        .iter()
        .map(|it| Frame {
            cursor: it.cursor,
            rowid: 0,
            vals: None,
        })
        .collect()
}

/// Window function calls of an expression (not inside subqueries).
fn collect_windows<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
    if (e.op == tk::FUNCTION || e.op == tk::AGG_FUNCTION)
        && e.has(ep::WIN_FUNC)
        && e.win.as_ref().is_some_and(|w| w.frame_type != tk::FILTER)
    {
        out.push(e);
        return;
    }
    for x in [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
    {
        collect_windows(x, out);
    }
    for x in e.list.iter().flatten() {
        collect_windows(x, out);
    }
}

/// Aggregate calls of an expression (not window functions, not inside subqueries).
fn collect_aggs<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
    if e.op == tk::AGG_FUNCTION
        && !(e.has(ep::WIN_FUNC) && e.win.as_ref().is_some_and(|w| w.frame_type != tk::FILTER))
    {
        out.push(e);
        return;
    }
    for x in [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
    {
        collect_aggs(x, out);
    }
    for x in e.list.iter().flatten() {
        collect_aggs(x, out);
    }
}

/// A column of the SELECT's own FROM clause outside any aggregate.
fn has_bare_column(e: &Expr, s: &Select) -> bool {
    if e.op == tk::AGG_FUNCTION {
        return false;
    }
    if e.op == tk::COLUMN {
        return e
            .col
            .is_some_and(|c| s.src.iter().any(|it| it.cursor == c.cursor));
    }
    [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
        .any(|x| has_bare_column(x, s))
        || e.list.iter().flatten().any(|x| has_bare_column(x, s))
}

fn order_sensitive(e: &Expr) -> bool {
    let n = e.token.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "group_concat"
            | "string_agg"
            | "json_group_array"
            | "json_group_object"
            | "jsonb_group_array"
            | "jsonb_group_object"
    ) && e.agg_order.is_none()
}

/// Whether a window function's value for a row depends on the order of rows that tie on the
/// window's PARTITION BY and ORDER BY.
fn window_value_sensitive(e: &Expr, w: &Window) -> bool {
    let n = e.token.to_ascii_lowercase();
    match n.as_str() {
        "rank" | "dense_rank" | "percent_rank" | "cume_dist" => false,
        "row_number" | "ntile" | "lag" | "lead" | "first_value" | "last_value" | "nth_value" => {
            true
        }
        _ => order_sensitive(e) || w.frame_type == tk::ROWS,
    }
}

/// Three-valued AND / OR.
fn and_or(is_and: bool, a: Option<bool>, b: Option<bool>) -> Option<bool> {
    if is_and {
        match (a, b) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        }
    } else {
        match (a, b) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        }
    }
}

/// `EP_Subquery`: the expression contains a subquery.
fn has_subquery(e: &Expr) -> bool {
    e.select.is_some()
        || [e.left.as_deref(), e.right.as_deref()]
            .into_iter()
            .flatten()
            .any(has_subquery)
        || e.list.iter().flatten().any(has_subquery)
}

/// `ExprAlwaysTrue` / `ExprAlwaysFalse` of a literal.
fn always(e: &Expr) -> Option<bool> {
    if e.has(ep::OUTER_ON) {
        return None;
    }
    match e.op {
        tk::TRUEFALSE => Some(e.token.eq_ignore_ascii_case("true")),
        tk::INTEGER if e.has(ep::INT_VALUE) => Some(e.ival != 0),
        _ => None,
    }
}

/// `sqlite3ExprSimplifiedAndOr`: the operand an AND/OR with a constant operand reduces to.
fn simplified_and_or(e: &Expr) -> Option<&Expr> {
    let (l, r) = (e.left.as_deref()?, e.right.as_deref()?);
    let simp = |x: &'_ Expr| -> Option<bool> { always(x) };
    let (la, ra) = (simp(l), simp(r));
    if e.op == tk::AND {
        if la == Some(true) || ra == Some(false) {
            return Some(r);
        }
        if ra == Some(true) || la == Some(false) {
            return Some(l);
        }
    } else {
        if la == Some(true) || ra == Some(false) {
            return Some(l);
        }
        if ra == Some(true) || la == Some(false) {
            return Some(r);
        }
    }
    None
}
