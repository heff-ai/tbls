//! Which FROM-clause subqueries SQLite's query flattener merges into their parent
//! (`flattenSubquery` and the loop of `sqlite3Select` that calls it, tag-select-0230/0240),
//! for the one place where flattening changes a result the evaluator can see: subtypes.
//!
//! A value's subtype (JSON's `J`, set by `json_each`/`json_tree` on their `value` column)
//! crosses a subquery boundary only when the subquery is flattened and its result column is
//! a bare column (`substExpr` copies the column; any other expression is wrapped in a
//! "soft" COLLATE whose code clears the subtype). A subquery run as a co-routine
//! (`translateColumnToCopy`: OP_Copy with P5=2) or materialized (records hold no subtypes)
//! clears it. A scalar subquery keeps the subtype of its value unless its expression could
//! produce one itself (`sqlite3ExprCanReturnSubtype`: then `OP_ClrSubtype`).
//!
//! The plan simulates the flattener over the resolved statement without rewriting it: the
//! statement the module constructor runs is `SELECT ... FROM <view>`, so the view itself is
//! the first candidate, under a parent with a plain result set.

use std::collections::HashSet;

use super::{Engine, collect_windows};
use crate::ast::{Expr, Select, jt, sf};
use crate::token::tk;

/// A subquery's identity during one evaluation (the resolved tree is not moved meanwhile).
pub(super) type SelPtr = *const Select;

pub(super) fn ptr(s: &Select) -> SelPtr {
    s as *const Select
}

/// The state of the parent SELECT `p` while its FROM terms are flattened into it.
#[derive(Clone, Default)]
struct Parent {
    where_: bool,
    limit: bool,
    order_by: bool,
    /// Every ORDER BY term is a copy of a result column (`iOrderByCol > 0`).
    order_by_cols: bool,
    /// `isAgg` (computed before the loop).
    agg: bool,
    distinct: bool,
    /// `SF_ComplexResult`: the result set holds a function or a subquery.
    complex: bool,
    /// `SF_Compound`.
    compound: bool,
    recursive: bool,
    /// `p->pWin`.
    win: bool,
    /// `SF_OrderByReqd`: an aggregate other than count(), min() and max().
    order_reqd: bool,
}

/// One FROM term of the parent.
#[derive(Clone, Copy)]
struct Term<'s> {
    sub: Option<&'s Select>,
    jointype: u8,
    materialized: bool,
    /// The cursor of a json_each / json_tree call (whose xBestIndex consumes an ORDER BY on
    /// its rowid).
    json_tvf: Option<i32>,
}

fn has_window(s: &Select) -> bool {
    let mut w = Vec::new();
    for it in &s.elist {
        collect_windows(&it.expr, &mut w);
    }
    for t in s.order_by.iter().flatten() {
        collect_windows(&t.expr, &mut w);
    }
    !w.is_empty()
}

fn is_agg(s: &Select) -> bool {
    s.group_by.is_some() || s.flags & sf::AGGREGATE != 0
}

fn is_distinct(s: &Select) -> bool {
    s.distinct || s.flags & sf::DISTINCT != 0
}

/// `EP_HasFunc | EP_Subquery` anywhere in the expression.
fn complex_expr(e: &Expr) -> bool {
    if matches!(
        e.op,
        tk::FUNCTION | tk::AGG_FUNCTION | tk::SELECT_E | tk::EXISTS_E
    ) || e.select.is_some()
    {
        return true;
    }
    [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
        .any(complex_expr)
        || e.list.iter().flatten().any(complex_expr)
}

/// Aggregate calls whose result depends on the order of their input (`NC_OrderAgg`): every
/// aggregate except count(), min() and max() (`SQLITE_FUNC_ANYORDER`).
fn order_agg(e: &Expr) -> bool {
    if e.op == tk::AGG_FUNCTION
        && e.win.is_none()
        && !matches!(e.token.to_ascii_lowercase().as_str(), "count" | "min" | "max")
    {
        return true;
    }
    [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
        .any(order_agg)
        || e.list.iter().flatten().any(order_agg)
}

fn parent_of(p: &Select) -> Parent {
    let agg = is_agg(p);
    Parent {
        where_: p.where_.is_some(),
        limit: p.limit.is_some(),
        order_by: p.order_by.is_some(),
        order_by_cols: p
            .order_by
            .iter()
            .flatten()
            .all(|t| t.order_by_col > 0),
        agg,
        distinct: is_distinct(p),
        complex: p.elist.iter().any(|it| complex_expr(&it.expr)),
        compound: false,
        recursive: p.flags & sf::RECURSIVE != 0,
        win: has_window(p),
        order_reqd: agg
            && (p.elist.iter().any(|it| order_agg(&it.expr))
                || p.having.as_ref().is_some_and(order_agg)
                || p
                    .order_by
                    .iter()
                    .flatten()
                    .any(|t| order_agg(&t.expr))),
    }
}

fn terms(s: &Select) -> Vec<Term<'_>> {
    s.src
        .iter()
        .map(|it| Term {
            sub: it.subquery.as_deref(),
            jointype: it.jointype,
            materialized: it.materialized,
            json_tvf: (it.func_args.is_some()
                && it.name.as_deref().is_some_and(|n| {
                    matches!(
                        n.to_ascii_lowercase().as_str(),
                        "json_each" | "json_tree" | "jsonb_each" | "jsonb_tree"
                    )
                }))
            .then_some(it.cursor),
        })
        .collect()
}

/// The arms of a compound, left to right.
pub(super) fn arms(s: &Select) -> Vec<&Select> {
    let mut v = Vec::new();
    let mut p = Some(s);
    while let Some(x) = p {
        v.push(x);
        p = x.prior.as_deref();
    }
    v.reverse();
    v
}

/// What the plan found.
#[derive(Default)]
pub(super) struct Plan {
    /// FROM subqueries the flattener merges into their parent.
    pub flattened: HashSet<SelPtr>,
    /// SELECTs compiled on their own whose rows leave through a sorter or a GROUP BY (an ORDER
    /// BY of their own or of a flattened subquery, a GROUP BY): their result values lose
    /// their subtypes (records hold none).
    pub sorted: HashSet<SelPtr>,
    /// The prepare error of a scalar subquery with more than one result column
    /// (`sqlite3SubselectError`, raised while the statement is coded).
    pub error: Option<String>,
}

impl Engine<'_> {
    /// The flattening plan of the statement `SELECT <columns> FROM <view>` whose view (or
    /// statement) body is `top`.
    pub(super) fn flatten_plan(&self, top: &Select) -> Plan {
        let mut plan = Plan::default();
        let mut deleted = HashSet::new();
        let p0 = Parent {
            order_by_cols: true,
            ..Parent::default()
        };
        let t = vec![Term {
            sub: Some(top),
            jointype: 0,
            materialized: false,
            json_tvf: None,
        }];
        self.plan_core(t, p0, Vec::new(), &mut plan, &mut deleted, 0);
        plan
    }

    /// `sqlite3Select` of a SELECT compiled on its own (a statement, a subquery that was not
    /// flattened, an expression subquery). `limit_added`: `sqlite3CodeSubselect` gives scalar
    /// and EXISTS subqueries a LIMIT.
    fn plan_select(
        &self,
        s: &Select,
        limit_added: bool,
        plan: &mut Plan,
        deleted: &mut HashSet<SelPtr>,
        depth: usize,
    ) {
        if depth > 200 {
            return;
        }
        if s.prior.is_none() {
            let mut st = parent_of(s);
            st.limit |= limit_added;
            self.plan_core(terms(s), st, vec![s], plan, deleted, depth + 1);
            return;
        }
        // multiSelect compiles each arm with sqlite3Select (SF_Compound on every arm); a
        // UNION ALL hands the compound's LIMIT to each arm, and an ORDER BY on the compound
        // is copied into each arm (multiSelectOrderBy).
        let all = arms(s).iter().skip(1).all(|a| a.op == tk::ALL);
        for a in arms(s) {
            let mut st = parent_of(a);
            st.compound = true;
            if s.order_by.is_some() {
                st.order_by = true;
            }
            if all && (s.limit.is_some() || limit_added) {
                st.limit = true;
            }
            self.plan_core(terms(a), st, vec![a], plan, deleted, depth + 1);
        }
    }

    /// The flattening loop over the FROM terms of a parent (`own` are the SELECTs whose
    /// expressions now belong to it), then everything compiled separately.
    fn plan_core<'s>(
        &self,
        mut items: Vec<Term<'s>>,
        mut st: Parent,
        mut own: Vec<&'s Select>,
        plan: &mut Plan,
        deleted: &mut HashSet<SelPtr>,
        depth: usize,
    ) {
        if depth > 200 {
            return;
        }
        // The SELECT whose ORDER BY the parent ends up with.
        let mut order_src: Option<&'s Select> = own.first().copied().filter(|p| p.order_by.is_some());
        let mut i = 0usize;
        while i < items.len() {
            let Some(&term) = items.get(i) else { break };
            let Some(sub) = term.sub else {
                i += 1;
                continue;
            };
            if term.materialized || is_agg(sub) {
                i += 1;
                continue;
            }
            // tag-select-0230: a FROM subquery's ORDER BY that does nothing is deleted.
            if sub.order_by.is_some()
                && (st.order_by || items.len() > 1)
                && sub.limit.is_none()
                && sub.flags & sf::RECURSIVE == 0
                && !st.order_reqd
            {
                deleted.insert(ptr(sub));
            }
            let sub_order = sub.order_by.is_some() && !deleted.contains(&ptr(sub));
            if sub_order
                && i == 0
                && st.complex
                && (items.len() == 1
                    || items
                        .get(1)
                        .is_some_and(|t| t.jointype & (jt::OUTER | jt::CROSS) != 0))
            {
                i += 1;
                continue;
            }
            if !self.may_flatten(&items, i, sub, sub_order, &st) {
                i += 1;
                continue;
            }
            plan.flattened.insert(ptr(sub));
            if sub.prior.is_some() {
                // The parent becomes a compound of one copy per arm (restrictions 17/18
                // guarantee the shape); each copy is then compiled as a compound arm.
                for a in arms(sub) {
                    plan.flattened.insert(ptr(a));
                    let mut copy = items.clone();
                    copy.splice(i..=i, terms(a));
                    if let Some(first) = copy.get_mut(i) {
                        first.jointype = (first.jointype & jt::LTORJ) | term.jointype;
                    }
                    let mut cst = st.clone();
                    cst.where_ |= a.where_.is_some();
                    cst.order_by = false;
                    cst.limit = false;
                    cst.compound = true;
                    cst.agg = false;
                    let mut cown = own.clone();
                    cown.push(a);
                    self.plan_core(copy, cst, cown, plan, deleted, depth + 1);
                }
                return;
            }
            let mut sub_items = terms(sub);
            if let Some(first) = sub_items.first_mut() {
                first.jointype = (first.jointype & jt::LTORJ) | term.jointype;
            }
            items.splice(i..=i, sub_items);
            st.where_ |= sub.where_.is_some();
            if sub_order {
                st.order_by = true;
                st.order_by_cols = false;
                order_src = Some(sub);
            }
            st.limit |= sub.limit.is_some();
            own.push(sub);
            i = 0;
        }
        // An ORDER BY needs a sorter unless a lone json_each/json_tree consumes it (its first
        // term is the rowid, ascending).
        let consumed = items.len() == 1
            && items.first().and_then(|t| t.json_tvf).is_some_and(|cur| {
                order_src
                    .and_then(|o| o.order_by.as_ref())
                    .and_then(|ob| ob.first())
                    .is_some_and(|t| {
                        !t.desc
                            && t.expr.op == tk::COLUMN
                            && t.expr.col.is_some_and(|c| c.cursor == cur && c.icol < 0)
                    })
            });
        if let Some(first) = own.first()
            && ((st.order_by && !consumed) || first.group_by.is_some())
        {
            plan.sorted.insert(ptr(first));
        }
        for t in &items {
            if let Some(sub) = t.sub {
                self.plan_select(sub, false, plan, deleted, depth + 1);
            }
        }
        for s in own {
            self.plan_exprs_of(s, plan, deleted, depth + 1);
        }
    }

    /// `flattenSubquery`'s restrictions (the numbers are SQLite's).
    fn may_flatten(
        &self,
        items: &[Term<'_>],
        i: usize,
        sub: &Select,
        sub_order: bool,
        st: &Parent,
    ) -> bool {
        let Some(term) = items.get(i) else {
            return false;
        };
        let sub_limit = sub.limit.is_some();
        if st.win || has_window(sub) {
            return false; // (25)
        }
        if (sub_limit && st.limit) || sub.offset.is_some() || (st.compound && sub_limit) {
            return false; // (13) (14) (15)
        }
        if sub.src.is_empty() || is_distinct(sub) {
            return false; // (7) (4)
        }
        if sub_limit && (items.len() > 1 || st.agg) {
            return false; // (8) (9)
        }
        if (st.order_by && sub_order) || (st.agg && sub_order) {
            return false; // (11) (16)
        }
        if sub_limit && (st.where_ || st.distinct) {
            return false; // (19) (21)
        }
        if sub.flags & sf::RECURSIVE != 0 {
            return false; // (22)
        }
        let mut outer_join = false;
        if term.jointype & (jt::OUTER | jt::LTORJ) != 0 {
            if sub.src.len() > 1 || st.distinct || term.jointype & jt::RIGHT != 0 {
                return false; // (3a) (3d) (26)
            }
            outer_join = true;
        }
        if i > 0
            && sub
                .src
                .first()
                .is_some_and(|t| t.jointype & jt::LTORJ != 0)
        {
            return false; // (27a)
        }
        if sub.prior.is_some() {
            if sub.order_by.is_some() {
                return false; // (20)
            }
            if st.agg || st.distinct || outer_join {
                return false; // (17d1) (17d2) (17f)
            }
            for a in arms(sub) {
                if is_agg(a)
                    || is_distinct(a)
                    || (a.prior.is_some() && a.op != tk::ALL)
                    || a.src.is_empty()
                    || has_window(a)
                {
                    return false; // (17a) (17b) (17c) (17e)
                }
                if i > 0 && a.src.first().is_some_and(|t| t.jointype & jt::LTORJ != 0) {
                    return false; // (17g) (27b)
                }
            }
            if st.order_by && !st.order_by_cols {
                return false; // (18)
            }
            if st.recursive {
                return false; // (23)
            }
            // (17h) compoundHasDifferentAffinities
            let all = arms(sub);
            if let Some(first) = all.first() {
                for (k, it) in first.elist.iter().enumerate() {
                    let aff = self.expr_affinity(&it.expr);
                    if all.iter().skip(1).any(|a| {
                        a.elist
                            .get(k)
                            .is_some_and(|x| self.expr_affinity(&x.expr) != aff)
                    }) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Expression subqueries of a SELECT's clauses, each compiled on its own.
    fn plan_exprs_of(
        &self,
        s: &Select,
        plan: &mut Plan,
        deleted: &mut HashSet<SelPtr>,
        depth: usize,
    ) {
        let mut ex: Vec<&Expr> = Vec::new();
        ex.extend(s.elist.iter().map(|it| &it.expr));
        ex.extend(s.where_.iter());
        ex.extend(s.having.iter());
        ex.extend(s.limit.iter());
        ex.extend(s.offset.iter());
        ex.extend(s.group_by.iter().flatten().map(|it| &it.expr));
        ex.extend(s.order_by.iter().flatten().map(|t| &t.expr));
        for it in &s.src {
            ex.extend(it.on.iter());
            ex.extend(it.func_args.iter().flatten());
        }
        for e in ex {
            self.plan_expr(e, 0, plan, deleted, depth);
        }
    }

    fn plan_expr(
        &self,
        e: &Expr,
        parent_op: u8,
        plan: &mut Plan,
        deleted: &mut HashSet<SelPtr>,
        depth: usize,
    ) {
        if depth > 400 {
            return;
        }
        if let Some(s) = &e.select {
            // A scalar subquery outside a row-value comparison must have one column.
            let n = s.elist.len();
            if e.op == tk::SELECT_E
                && n != 1
                && plan.error.is_none()
                && !matches!(
                    parent_op,
                    tk::EQ
                        | tk::NE
                        | tk::LT
                        | tk::LE
                        | tk::GT
                        | tk::GE
                        | tk::IS
                        | tk::ISNOT
                        | tk::BETWEEN_E
                        | tk::IN_E
                )
            {
                plan.error = Some(format!("sub-select returns {n} columns - expected 1"));
            }
            let limit = matches!(e.op, tk::SELECT_E | tk::EXISTS_E);
            self.plan_select(s, limit, plan, deleted, depth + 1);
        }
        for x in [e.left.as_deref(), e.right.as_deref()].into_iter().flatten() {
            self.plan_expr(x, e.op, plan, deleted, depth + 1);
        }
        for x in e.list.iter().flatten() {
            self.plan_expr(x, e.op, plan, deleted, depth + 1);
        }
    }
}

/// `sqlite3ExprCanReturnSubtype`: a function with `SQLITE_RESULT_SUBTYPE` reachable through
/// functions, CASE, unary `+`, COLLATE and CAST.
pub(super) fn can_return_subtype(e: &Expr) -> bool {
    match e.op {
        tk::CASE_E | tk::UPLUS | tk::COLLATE_E | tk::CAST_E => {}
        tk::FUNCTION | tk::AGG_FUNCTION => {
            if result_subtype(&e.token) {
                return true;
            }
        }
        _ => return false,
    }
    [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
        .any(can_return_subtype)
        || e.list.iter().flatten().any(can_return_subtype)
}

/// The functions of the Go build registered with `SQLITE_RESULT_SUBTYPE` (json.c's `bWS`,
/// fts5's `fts5_locale` / `fts5_insttoken`).
fn result_subtype(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "json"
            | "json_array"
            | "json_array_insert"
            | "json_extract"
            | "->"
            | "json_insert"
            | "json_object"
            | "json_patch"
            | "json_quote"
            | "json_remove"
            | "json_replace"
            | "json_set"
            | "json_group_array"
            | "jsonb_group_array"
            | "json_group_object"
            | "jsonb_group_object"
            | "fts5_locale"
            | "fts5_insttoken"
    )
}
