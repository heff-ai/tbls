//! Parse trees, shaped like SQLite's `Expr`, `ExprList`, `Select` and `SrcList` so that the
//! resolver can follow sqliteInt.h / resolve.c / select.c closely.

/// `EP_*` expression flags this crate uses.
pub mod ep {
    /// A `TK_ID` written with double quotes (candidate double-quoted string literal).
    pub const DBL_QUOTED: u32 = 1 << 0;
    /// `f(DISTINCT ...)`.
    pub const DISTINCT: u32 = 1 << 1;
    /// An integer literal that fits in 32 bits; the value is in `Expr::ival`.
    pub const INT_VALUE: u32 = 1 << 2;
    /// Integer literal 0 (`EP_IsFalse`) / non-zero (`EP_IsTrue`).
    pub const IS_FALSE: u32 = 1 << 3;
    pub const IS_TRUE: u32 = 1 << 4;
    /// The expression contains an aggregate (set by name resolution).
    pub const AGG: u32 = 1 << 5;
    /// The expression contains a window function (set by name resolution).
    pub const WIN: u32 = 1 << 6;
    /// A `likely()`, `unlikely()` or `likelihood()` call (skipped like COLLATE).
    pub const UNLIKELY: u32 = 1 << 7;
    /// `TK_FUNCTION` with an OVER or FILTER clause (`EP_WinFunc`).
    pub const WIN_FUNC: u32 = 1 << 8;
    /// An infix function (`LIKE`, `GLOB`, `MATCH`, `REGEXP`, `->`, `->>`).
    pub const INFIX_FUNC: u32 = 1 << 9;
    /// ON clause of an inner / outer join moved into WHERE.
    pub const INNER_ON: u32 = 1 << 10;
    pub const OUTER_ON: u32 = 1 << 11;
    /// The expression contains a function call.
    pub const HAS_FUNC: u32 = 1 << 12;
    /// A quoted identifier (`EP_Quoted`).
    pub const QUOTED: u32 = 1 << 13;
    /// The expression contains a COLLATE operator (`EP_Collate`).
    pub const COLLATE: u32 = 1 << 14;
    /// `EP_Propagate` (copied from children to parents).
    pub const PROPAGATE: u32 = HAS_FUNC | COLLATE;
}

/// A resolved column reference (`TK_COLUMN`): `iTable` (cursor), `iColumn` and `y.pTab` (an
/// index into the resolver's table arena).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColRef {
    pub cursor: i32,
    pub icol: i32,
    pub table: usize,
}

/// SQLite's `Window`.
#[derive(Debug, Clone, Default)]
pub struct Window {
    /// Name of a window (WINDOW clause) or `None`.
    pub name: Option<String>,
    /// `OVER name` or the base window inside `OVER (base ...)`.
    pub base: Option<String>,
    pub partition: Option<Vec<Expr>>,
    pub order_by: Option<Vec<SortItem>>,
    /// `TK_RANGE`, `TK_ROWS`, `TK_GROUPS`, `TK_FILTER` (FILTER only) or 0.
    pub frame_type: u8,
    pub start: Option<Box<Expr>>,
    pub end: Option<Box<Expr>>,
    pub filter: Option<Box<Expr>>,
    /// The OVER clause was just `OVER name`.
    pub over_name_only: bool,
    /// No frame was given (`bImplicitFrame`).
    pub implicit_frame: bool,
    /// `eStart` / `eEnd`: `TK_UNBOUNDED`, `TK_CURRENT`, `TK_PRECEDING` or `TK_FOLLOWING`.
    pub e_start: u8,
    pub e_end: u8,
    /// `eExclude`: 0 (or `TK_NO`), `TK_CURRENT`, `TK_GROUP` or `TK_TIES`.
    pub e_exclude: u8,
}

/// SQLite's `Expr`.
#[derive(Debug, Clone, Default)]
pub struct Expr {
    pub op: u8,
    /// `u.zToken` (dequoted for identifiers and strings).
    pub token: String,
    pub ival: i32,
    pub flags: u32,
    pub left: Option<Box<Expr>>,
    pub right: Option<Box<Expr>>,
    /// `x.pList`.
    pub list: Option<Vec<Expr>>,
    /// `x.pSelect`.
    pub select: Option<Box<Select>>,
    /// `y.pWin`.
    pub win: Option<Box<Window>>,
    /// ORDER BY of an aggregate call (`pLeft` = TK_ORDER).
    pub agg_order: Option<Vec<SortItem>>,
    /// Resolved column (`TK_COLUMN`).
    pub col: Option<ColRef>,
    /// `w.iJoin`: the cursor of the right table of the join whose ON clause this is.
    pub join_cursor: i32,
    /// `affExpr`.
    pub aff: u8,
    /// `op2`: the operator of a `TK_TRUTH` (`TK_IS` / `TK_ISNOT`).
    pub op2: u8,
}

impl Expr {
    pub fn new(op: u8, token: impl Into<String>) -> Expr {
        Expr {
            op,
            token: token.into(),
            ..Default::default()
        }
    }

    pub fn has(&self, f: u32) -> bool {
        self.flags & f != 0
    }

    /// `sqlite3ExprSetHeightAndFlags` for a node whose `x.pList` was attached: copy the
    /// propagated flags of the list items.
    pub fn propagate_list(&mut self) {
        let f = self
            .list
            .iter()
            .flatten()
            .fold(0, |f, x| f | (x.flags & ep::PROPAGATE));
        self.flags |= f;
    }

    pub fn unary(op: u8, e: Expr) -> Expr {
        let flags = e.flags & ep::PROPAGATE;
        Expr {
            op,
            left: Some(Box::new(e)),
            flags,
            ..Default::default()
        }
    }

    pub fn binary(op: u8, l: Expr, r: Expr) -> Expr {
        let flags = (l.flags | r.flags) & ep::PROPAGATE;
        Expr {
            op,
            left: Some(Box::new(l)),
            right: Some(Box::new(r)),
            flags,
            ..Default::default()
        }
    }
}

/// One `ExprList` item of a result set or GROUP BY list.
#[derive(Debug, Clone, Default)]
pub struct Item {
    pub expr: Expr,
    /// `zEName`.
    pub ename: Option<String>,
    /// `fg.eEName`.
    pub ename_kind: u8,
    /// `fg.bUsingTerm`: a USING column added by the `*` expansion of a nested FROM.
    pub using_term: bool,
    /// `fg.bNoExpand`: omit from a later `*` expansion.
    pub no_expand: bool,
}

pub const ENAME_NAME: u8 = 0;
pub const ENAME_SPAN: u8 = 1;
/// `zEName` is "DATABASE.TABLE.COLUMN" (the `*` expansion of a nested FROM).
pub const ENAME_TAB: u8 = 2;
/// `zEName` is "DATABASE.TABLE.<rowid alias>" (the implicit rowid of a nested FROM term).
pub const ENAME_ROWID: u8 = 3;

/// One ORDER BY / sortlist / index term.
#[derive(Debug, Clone, Default)]
pub struct SortItem {
    pub expr: Expr,
    pub desc: bool,
    /// `NULLS FIRST` / `NULLS LAST` was given.
    pub nulls: bool,
    /// `KEYINFO_ORDER_BIGNULL`: the NULLS order given is not the default of the direction.
    pub bignull: bool,
    /// `u.x.iOrderByCol`.
    pub order_by_col: u16,
}

/// Join type bits (`JT_*`).
pub mod jt {
    pub const INNER: u8 = 0x01;
    pub const CROSS: u8 = 0x02;
    pub const NATURAL: u8 = 0x04;
    pub const LEFT: u8 = 0x08;
    pub const RIGHT: u8 = 0x10;
    pub const OUTER: u8 = 0x20;
    pub const LTORJ: u8 = 0x40;
    pub const ERROR: u8 = 0x80;
}

/// SQLite's `SrcItem`.
#[derive(Debug, Clone, Default)]
pub struct SrcItem {
    pub name: Option<String>,
    pub db: Option<String>,
    pub alias: Option<String>,
    pub subquery: Option<Box<Select>>,
    /// Arguments of a table-valued function.
    pub func_args: Option<Vec<Expr>>,
    pub indexed_by: Option<String>,
    pub not_indexed: bool,
    pub on: Option<Expr>,
    pub using: Option<Vec<String>>,
    pub jointype: u8,
    /// A parenthesized join `(a JOIN b)` kept as a nested FROM.
    pub nested_from: bool,
    // name resolution
    /// `pSTab` (index into the resolver's table arena).
    pub tab: Option<usize>,
    pub cursor: i32,
    pub is_cte: bool,
    /// A reference to a CTE declared `AS MATERIALIZED` (never flattened).
    pub materialized: bool,
    pub is_recursive: bool,
    pub is_view: bool,
    pub synth_using: bool,
}

/// One common table expression.
#[derive(Debug, Clone)]
pub struct Cte {
    pub name: String,
    pub cols: Option<Vec<String>>,
    pub select: Select,
    /// `AS MATERIALIZED` (`M10d_Yes`).
    pub materialized: bool,
}

/// SQLite's `Select`; a compound is a chain through `prior` whose head is the rightmost
/// SELECT, as in SQLite.
#[derive(Debug, Clone, Default)]
pub struct Select {
    /// `TK_SELECT`, `TK_UNION`, `TK_ALL`, `TK_EXCEPT`, `TK_INTERSECT`.
    pub op: u8,
    pub prior: Option<Box<Select>>,
    pub distinct: bool,
    pub elist: Vec<Item>,
    pub src: Vec<SrcItem>,
    pub where_: Option<Expr>,
    pub group_by: Option<Vec<Item>>,
    pub having: Option<Expr>,
    pub order_by: Option<Vec<SortItem>>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
    pub with: Option<Vec<Cte>>,
    pub win_defn: Vec<Window>,
    pub flags: u32,
    /// `selId`: the SELECT's number in the order the parser created them.
    pub sel_id: u32,
}

/// `SF_*` flags this crate uses.
pub mod sf {
    pub const VALUES: u32 = 1 << 0;
    pub const MULTI_VALUE: u32 = 1 << 1;
    pub const EXPANDED: u32 = 1 << 2;
    pub const RESOLVED: u32 = 1 << 3;
    pub const AGGREGATE: u32 = 1 << 4;
    pub const NESTED_FROM: u32 = 1 << 6;
    pub const RECURSIVE: u32 = 1 << 7;
    pub const HAS_TYPE_INFO: u32 = 1 << 8;
    pub const DISTINCT: u32 = 1 << 9;
    pub const ON_TO_WHERE: u32 = 1 << 10;
}

/// `SQLITE_MAX_EXPR_DEPTH` of the Go build.
pub const MAX_EXPR_DEPTH: u32 = 1000;

/// `Expr.nHeight` as SQLite computes it when it builds the tree (`exprSetHeight`): 1 for a
/// leaf, else one more than the tallest operand, argument or (`heightOfSelect`) expression of a
/// subquery. A COLLATE node is allocated without `exprSetHeight` (height 1).
pub fn expr_height(e: &Expr) -> u32 {
    if e.op == crate::token::tk::COLLATE_E {
        return 1;
    }
    let mut h = 0u32;
    for x in [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
    {
        h = h.max(expr_height(x));
    }
    for x in e.list.iter().flatten() {
        h = h.max(expr_height(x));
    }
    if let Some(s) = e.select.as_deref() {
        h = h.max(select_height(s));
    }
    h.saturating_add(1)
}

/// `heightOfSelect`: the tallest expression of a SELECT and of its compound priors (its WHERE,
/// HAVING, LIMIT, result, GROUP BY and ORDER BY expressions).
pub fn select_height(s: &Select) -> u32 {
    let mut h = 0u32;
    let mut p = Some(s);
    while let Some(sel) = p {
        for x in [sel.where_.as_ref(), sel.having.as_ref(), sel.limit.as_ref()]
            .into_iter()
            .flatten()
        {
            h = h.max(expr_height(x));
        }
        for it in sel.elist.iter().chain(sel.group_by.iter().flatten()) {
            h = h.max(expr_height(&it.expr));
        }
        for it in sel.order_by.iter().flatten() {
            h = h.max(expr_height(&it.expr));
        }
        p = sel.prior.as_deref();
    }
    h
}
