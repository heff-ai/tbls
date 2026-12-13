//! A recursive-descent port of SQLite 3.54.1's grammar (parse.y) for the statements stored in
//! `sqlite_schema`: CREATE TABLE, CREATE VIRTUAL TABLE, CREATE VIEW, CREATE INDEX and CREATE
//! TRIGGER, with the full SELECT and expression grammar. The parse actions that shape the
//! in-memory schema are kept: CREATE TABLE is turned into the sequence of `sqlite3AddColumn`,
//! `sqlite3AddPrimaryKey`, ... calls the LALR parser makes, and expressions are built the way
//! the actions build them (LIKE becomes a function call, `x IN ()` a constant, and so on).
//!
//! Anything the grammar does not accept is an error; the caller treats an error as a schema
//! SQLite could not load either (or one this port cannot read) and answers `Unsupported`.

use crate::ast::{Cte, Expr, Item, Select, SortItem, SrcItem, Window, ep, jt, sf};
use crate::ast::{ENAME_NAME, ENAME_SPAN};
use crate::token::{Tok, dequote, falls_back_to_id, span, tk};

/// `OE_*` conflict / FK action codes.
pub mod oe {
    pub const NONE: u8 = 0;
    pub const ROLLBACK: u8 = 1;
    pub const ABORT: u8 = 2;
    pub const FAIL: u8 = 3;
    pub const IGNORE: u8 = 4;
    pub const REPLACE: u8 = 5;
    pub const RESTRICT: u8 = 7;
    pub const SET_NULL: u8 = 8;
    pub const SET_DFLT: u8 = 9;
    pub const CASCADE: u8 = 10;
    pub const DEFAULT: u8 = 11;
}

/// One build.c call made while CREATE TABLE is parsed, in parse order.
#[derive(Debug, Clone)]
pub enum Action {
    /// `sqlite3AddColumn(name token, type span)`.
    Column { name: String, ty: Option<String> },
    /// `sqlite3AddNotNull(onError)`.
    NotNull(u8),
    /// `sqlite3AddDefaultValue` (the span text; whether the expression is constant as
    /// `sqlite3ExprIsConstantOrFunction(pExpr, init.busy)` decides).
    Default(String, bool),
    /// `sqlite3AddPrimaryKey(pList, onError, autoInc, sortOrder)`.
    PrimaryKey {
        list: Option<Vec<SortItem>>,
        on_error: u8,
        autoinc: bool,
        desc: bool,
    },
    /// `sqlite3CreateIndex(..., pList, onError, ..., SQLITE_IDXTYPE_UNIQUEKEY)`.
    Unique {
        list: Option<Vec<SortItem>>,
        on_error: u8,
    },
    /// `sqlite3AddCollateType`.
    Collate(String),
    /// `sqlite3AddGenerated` (the optional type word).
    Generated(Option<String>),
    /// `sqlite3CreateForeignKey(pFromCol, pTo, pToCol, flags)`.
    ForeignKey {
        from: Option<Vec<String>>,
        to: String,
        to_cols: Option<Vec<String>>,
        flags: u32,
    },
}

#[derive(Debug, Clone)]
pub struct TableDef {
    pub name: String,
    pub db: Option<String>,
    pub temp: bool,
    pub actions: Vec<Action>,
    pub without_rowid: bool,
    pub strict: bool,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Table(TableDef),
    Virtual {
        name: String,
        db: Option<String>,
        module: String,
        args: Vec<String>,
    },
    View {
        name: String,
        db: Option<String>,
        temp: bool,
        cols: Option<Vec<String>>,
        select: Box<Select>,
    },
    Index {
        name: String,
        db: Option<String>,
        table: String,
        unique: bool,
        items: Vec<SortItem>,
        partial: Option<Expr>,
    },
    Trigger {
        name: String,
        db: Option<String>,
        table: String,
        table_db: Option<String>,
        /// INSTEAD OF.
        instead: bool,
        /// AFTER was given (BEFORE is the default trigger time).
        after: bool,
    },
}

/// Bound on the parser's recursion. SQLite stops much earlier (parser stack of 2500 entries,
/// expression height 1000); this only guards the reader's stack (see `DEEP_STACK` in lib.rs).
const MAX_DEPTH: u32 = 20_000;

type PResult<T> = Result<T, String>;

pub struct Parser<'a> {
    src: &'a str,
    toks: Vec<Tok>,
    i: usize,
    depth: u32,
    in_trigger: bool,
    /// Variables seen (`pParse->nVar`).
    pub n_var: u32,
    /// SELECTs created so far (`pParse->nSelect`, the source of `selId`).
    n_select: u32,
    /// What SQLite's start-of-statement action (`sqlite3StartTable`, `sqlite3BeginTrigger`,
    /// `sqlite3VtabBeginParse`) sees, once the parser got that far (also on a later error).
    pub header: Option<Header>,
    /// `ifnotexists` of the statement.
    if_not_exists: bool,
    /// The last name token parsed by `two_part_name`, as written.
    last_raw: String,
    /// The (partial) column list of a CREATE TABLE when its parse failed.
    pub partial_actions: Vec<Action>,
    /// Names the CHECK constraints and generated columns of a CREATE TABLE refer to
    /// ("\0subquery" for a subquery, "\0function" for a function call).
    pub check_refs: Vec<String>,
    /// The CHECK constraint expressions of a CREATE TABLE, in order (`pTab->pCheck`).
    pub checks: Vec<Expr>,
    /// The generated column expressions, in column order.
    pub gen_exprs: Vec<Expr>,
}

/// The start of a CREATE TABLE / VIRTUAL TABLE / TRIGGER statement (see `Parser::header`).
#[derive(Debug, Clone, Default)]
pub struct Header {
    /// "table" or "trigger".
    pub kind: &'static str,
    pub name: String,
    pub db: Option<String>,
}

/// The column names (and markers) an expression of a CHECK constraint or generated column
/// refers to.
/// [`collect_refs`] of a CHECK constraint.
fn collect_check_refs(e: &Expr, out: &mut Vec<String>) {
    let from = out.len();
    collect_refs(e, out);
    for r in out.iter_mut().skip(from) {
        if r == PARAMETER {
            *r = CHECK_PARAMETER.into();
        }
    }
}

fn collect_refs(e: &Expr, out: &mut Vec<String>) {
    match e.op {
        tk::ID => out.push(e.token.clone()),
        // A parameter (`?`, `:x`, ...): resolveExprStep reports it (see CHECK_PARAMETER).
        tk::VARIABLE => out.push(PARAMETER.into()),
        tk::DOT => {
            let mut r = e;
            while r.op == tk::DOT {
                match r.right.as_deref() {
                    Some(x) => r = x,
                    None => break,
                }
            }
            out.push(format!("\u{0}qualified {}", r.token));
        }
        tk::FUNCTION => {
            let n = e.list.as_ref().map(Vec::len).unwrap_or(0);
            let known = crate::functions::find(&e.token, i32::try_from(n).unwrap_or(i32::MAX))
                .is_some_and(|f| !f.is_agg && !f.is_window());
            if !known || e.win.is_some() || e.agg_order.is_some() {
                out.push(format!("\u{0}function {}", e.token));
            }
        }
        _ => {}
    }
    if e.select.is_some() {
        out.push("\u{0}subquery".into());
    }
    for x in [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
    {
        collect_refs(x, out);
    }
    for x in e.list.iter().flatten() {
        collect_refs(x, out);
    }
}

/// `sqlite3ExprIsConstantOrFunction(p, 1)` (eCode 5, the schema load): column names (other
/// than an unquoted TRUE/FALSE), qualified names, RAISE, window functions and subqueries are not
/// constant; functions, parameters (made NULL) and literals are.
fn default_is_constant(e: &Expr) -> bool {
    match e.op {
        tk::ID => {
            if e.flags & (crate::ast::ep::QUOTED | crate::ast::ep::INT_VALUE) == 0
                && (e.token.eq_ignore_ascii_case("true") || e.token.eq_ignore_ascii_case("false"))
            {
                return true;
            }
            return false;
        }
        tk::DOT | tk::RAISE_E | tk::COLUMN => return false,
        tk::FUNCTION if e.win.is_some() => return false,
        _ => {}
    }
    if e.select.is_some() {
        return false;
    }
    [e.left.as_deref(), e.right.as_deref()]
        .into_iter()
        .flatten()
        .all(default_is_constant)
        && e.list.iter().flatten().all(default_is_constant)
}

/// The parse error of a CREATE TABLE ... AS SELECT read from the schema (see `create_table`).
pub const CTAS: &str = "\u{0}CREATE TABLE AS SELECT";
/// `yyStackOverflow`'s message.
pub const RECURSION_LIMIT: &str = "Recursion limit";

/// A parameter in a CHECK or generated column expression (`check_refs`).
pub const PARAMETER: &str = "\u{0}parameter";
/// A parameter in a CHECK constraint (`check_refs`): `parameters prohibited in CHECK
/// constraints` when nothing else in the table's expressions fails to resolve.
pub const CHECK_PARAMETER: &str = "\u{0}parameter in a CHECK constraint";

/// The error of a schema statement followed by more text after its semicolon.
pub const TRAILING: &str = "\u{0}text after the statement";

fn syntax(what: &str) -> String {
    format!("near \"{what}\": syntax error")
}

/// `sqlite3GetInt32`.
pub fn get_int32(z: &str) -> Option<i32> {
    let b = z.as_bytes();
    let (neg, mut s) = match b.first() {
        Some(b'-') => (true, 1),
        Some(b'+') => (false, 1),
        _ => (false, 0),
    };
    if !neg && s == 0 && b.first() == Some(&b'0') && matches!(b.get(1), Some(b'x' | b'X')) {
        if !b.get(2).is_some_and(u8::is_ascii_hexdigit) {
            return None;
        }
        let mut k = 2;
        while b.get(k) == Some(&b'0') {
            k += 1;
        }
        let mut u: u32 = 0;
        let mut n = 0;
        while n < 8 && b.get(k + n).is_some_and(u8::is_ascii_hexdigit) {
            let d = b
                .get(k + n)
                .map(|c| (*c as char).to_digit(16).unwrap_or(0))
                .unwrap_or(0);
            u = u.wrapping_mul(16).wrapping_add(d);
            n += 1;
        }
        if u & 0x8000_0000 == 0 && !b.get(k + n).is_some_and(u8::is_ascii_hexdigit) {
            return i32::try_from(u).ok();
        }
        return None;
    }
    if !b.get(s).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    while b.get(s) == Some(&b'0') {
        s += 1;
    }
    let mut v: i64 = 0;
    let mut n = 0;
    while n < 11 {
        match b.get(s + n) {
            Some(c) if c.is_ascii_digit() => {
                v = v * 10 + i64::from(c - b'0');
                n += 1;
            }
            _ => break,
        }
    }
    if n > 10 {
        return None;
    }
    if v - i64::from(neg) > 2_147_483_647 {
        return None;
    }
    if neg {
        v = -v;
    }
    i32::try_from(v).ok()
}

/// The expression for an integer literal token (`sqlite3ExprAlloc(TK_INTEGER)`).
fn int_expr(text: &str) -> Expr {
    let mut e = Expr::new(tk::INTEGER, text);
    if let Some(v) = get_int32(text) {
        e.flags |= ep::INT_VALUE | if v != 0 { ep::IS_TRUE } else { ep::IS_FALSE };
        e.ival = v;
    }
    e
}

impl<'a> Parser<'a> {
    pub fn new(src: &'a str) -> PResult<Parser<'a>> {
        Ok(Parser {
            src,
            toks: tokenize_all(src)?,
            i: 0,
            depth: 0,
            in_trigger: false,
            n_var: 0,
            n_select: 0,
            header: None,
            if_not_exists: false,
            last_raw: String::new(),
            partial_actions: Vec::new(),
            check_refs: Vec::new(),
            checks: Vec::new(),
            gen_exprs: Vec::new(),
        })
    }

    fn peek(&self) -> u8 {
        self.toks.get(self.i).map(|t| t.t).unwrap_or(0)
    }
    fn peek_at(&self, k: usize) -> u8 {
        self.toks.get(self.i + k).map(|t| t.t).unwrap_or(0)
    }
    fn tok(&self) -> Option<Tok> {
        self.toks.get(self.i).copied()
    }
    fn text_of(&self, t: Tok) -> &'a str {
        self.src.get(t.s..t.e).unwrap_or_default()
    }
    fn cur_text(&self) -> &'a str {
        self.tok().map(|t| self.text_of(t)).unwrap_or("")
    }
    /// Start of the current token (`scanpt`), or the end of the text.
    fn pos(&self) -> usize {
        self.tok().map(|t| t.s).unwrap_or(self.src.len())
    }
    fn err<T>(&self) -> PResult<T> {
        if self.tok().is_none() {
            // yy_syntax_error on the TK_SEMI the parser gets at the end of the text.
            return Err("incomplete input".into());
        }
        if self.peek() == tk::ILLEGAL {
            return Err(format!("unrecognized token: \"{}\"", self.cur_text()));
        }
        Err(syntax(self.cur_text()))
    }
    fn eat(&mut self, t: u8) -> bool {
        if self.peek() == t {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, t: u8) -> PResult<Tok> {
        match self.tok() {
            Some(x) if x.t == t => {
                self.i += 1;
                Ok(x)
            }
            _ => self.err(),
        }
    }
    /// `sqlite3SelectNew`'s `selId = ++pParse->nSelect`.
    fn new_sel_id(&mut self) -> u32 {
        self.n_select += 1;
        self.n_select
    }

    fn enter(&mut self) -> PResult<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            // SQLite's parser stack (SQLITE_MAX_PARSER_DEPTH 2500 entries) overflows long
            // before this depth: `yyStackOverflow` reports "Recursion limit".
            return Err(RECURSION_LIMIT.into());
        }
        Ok(())
    }
    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// `ID` with keyword fallback.
    fn is_id(t: u8) -> bool {
        t == tk::ID || falls_back_to_id(t)
    }
    /// `nm ::= ID|INDEXED|JOIN_KW | STRING` (with fallback).
    fn is_nm(t: u8) -> bool {
        Self::is_id(t) || t == tk::INDEXED || t == tk::JOIN_KW || t == tk::STRING
    }
    fn nm(&mut self) -> PResult<Tok> {
        match self.tok() {
            Some(t) if Self::is_nm(t.t) => {
                self.i += 1;
                Ok(t)
            }
            _ => self.err(),
        }
    }
    fn nm_text(&mut self) -> PResult<String> {
        let t = self.nm()?;
        Ok(dequote(self.text_of(t)))
    }
    /// `nm dbnm`: (name, database).
    fn two_part_name(&mut self) -> PResult<(String, Option<String>)> {
        self.last_raw = self.cur_text().to_string();
        let a = self.nm_text()?;
        if self.eat(tk::DOT) {
            self.last_raw = self.cur_text().to_string();
            let b = self.nm_text()?;
            return Ok((b, Some(a)));
        }
        Ok((a, None))
    }

    fn set_header(&mut self, kind: &'static str, name: &str, db: &Option<String>) {
        self.header = Some(Header {
            kind,
            name: name.to_string(),
            db: db.clone(),
        });
    }

    /// Whether the statement had IF NOT EXISTS.
    pub fn had_if_not_exists(&self) -> bool {
        self.if_not_exists
    }

    /// The name token of the statement's object as written.
    pub fn raw_name(&self) -> &str {
        &self.last_raw
    }

    /// The statement must end here: nothing, or a final `;` with nothing after it.
    fn finish(&mut self) -> PResult<()> {
        match self.tok() {
            None => Ok(()),
            Some(t) if t.t == tk::SEMI && t.e == self.src.len() => Ok(()),
            // `zEnd[0]`: text after the statement's semicolon (sqlite3InitCallback reports
            // a malformed schema without detail).
            Some(t) if t.t == tk::SEMI => Err(TRAILING.into()),
            _ => self.err(),
        }
    }

    /// Parse one schema statement.
    pub fn parse_schema_stmt(&mut self) -> PResult<Stmt> {
        self.expect(tk::CREATE)?;
        let stmt = match self.peek() {
            tk::TEMP if self.peek_at(1) == tk::TABLE => {
                self.i += 1;
                self.create_table(true)?
            }
            tk::TABLE => self.create_table(false)?,
            tk::VIRTUAL => self.create_vtab()?,
            tk::TEMP if self.peek_at(1) == tk::VIEW => {
                self.i += 1;
                self.create_view(true)?
            }
            tk::VIEW => self.create_view(false)?,
            tk::UNIQUE | tk::INDEX => self.create_index()?,
            tk::TEMP if self.peek_at(1) == tk::TRIGGER => {
                self.i += 1;
                self.create_trigger()?
            }
            tk::TRIGGER => self.create_trigger()?,
            _ => return self.err(),
        };
        self.finish()?;
        Ok(stmt)
    }

    fn if_not_exists(&mut self) -> PResult<()> {
        if self.peek() == tk::IF {
            self.i += 1;
            self.expect(tk::NOT)?;
            self.expect(tk::EXISTS)?;
            self.if_not_exists = true;
        }
        Ok(())
    }

    // ------------------------------------------------------------------ CREATE TABLE

    fn create_table(&mut self, temp: bool) -> PResult<Stmt> {
        self.expect(tk::TABLE)?;
        self.if_not_exists()?;
        let (name, db) = self.two_part_name()?;
        if self.peek() == tk::AS {
            // sqlite3StartTable runs, then sqlite3EndTable refuses a CREATE TABLE ... AS
            // SELECT while the schema loads (`sqlite3ErrorMsg(pParse, "")`).
            self.set_header("table", &name, &db);
            return Err(CTAS.into());
        }
        let raw = self.last_raw.clone();
        // sqlite3StartTable runs when the name is followed by "(".
        if self.peek() == tk::LP {
            self.set_header("table", &name, &db);
        }
        self.expect(tk::LP)?;
        let mut actions = Vec::new();
        let r = self.table_body(&mut actions);
        if let Err(e) = r {
            self.partial_actions = actions;
            return Err(e);
        }
        let (without_rowid, strict) = r.unwrap_or_default();
        self.last_raw = raw;
        Ok(Stmt::Table(TableDef {
            name,
            db,
            temp,
            actions,
            without_rowid,
            strict,
        }))
    }

    /// The column list, constraints and options of CREATE TABLE.
    fn table_body(&mut self, actions: &mut Vec<Action>) -> PResult<(bool, bool)> {
        // columnlist
        loop {
            self.column_def(actions)?;
            if self.peek() == tk::COMMA
                && !matches!(
                    self.peek_at(1),
                    tk::CONSTRAINT | tk::PRIMARY | tk::UNIQUE | tk::CHECK | tk::FOREIGN
                )
            {
                self.i += 1;
                continue;
            }
            break;
        }
        // conslist_opt ::= COMMA conslist
        if self.eat(tk::COMMA) {
            loop {
                self.table_constraint(actions)?;
                // tconscomma ::= COMMA | .
                self.eat(tk::COMMA);
                if self.peek() == tk::RP {
                    break;
                }
            }
        }
        self.expect(tk::RP)?;
        // table_option_set ::= . | table_option | table_option_set COMMA table_option
        // (an empty set may be followed by a comma). A table_option is reduced, and an
        // unknown one reported, only when the token after it can follow it.
        let (mut without_rowid, mut strict) = (false, false);
        if self.peek() != 0 && self.peek() != tk::SEMI {
            let mut first = true;
            loop {
                if !(first && self.peek() == tk::COMMA) {
                    let without = self.peek() == tk::WITHOUT && Self::is_nm(self.peek_at(1));
                    if without {
                        self.i += 1;
                    }
                    let w = self.nm()?;
                    if !matches!(self.peek(), tk::COMMA | tk::SEMI | 0) {
                        return self.err();
                    }
                    let word = self.text_of(w);
                    if without && word.eq_ignore_ascii_case("rowid") {
                        without_rowid = true;
                    } else if !without && word.eq_ignore_ascii_case("strict") {
                        strict = true;
                    } else {
                        return Err(format!("unknown table option: {word}"));
                    }
                }
                first = false;
                if !self.eat(tk::COMMA) {
                    break;
                }
            }
        }
        Ok((without_rowid, strict))
    }

    fn column_def(&mut self, actions: &mut Vec<Action>) -> PResult<()> {
        let name_tok = self.nm()?;
        let name = self.text_of(name_tok).to_string();
        // typetoken: typename words are ID or STRING (fallback keywords included).
        let mut ty = None;
        if Self::is_id(self.peek()) || self.peek() == tk::STRING {
            let s = self.pos();
            let mut e = s;
            while Self::is_id(self.peek()) || self.peek() == tk::STRING {
                e = self.tok().map(|t| t.e).unwrap_or(e);
                self.i += 1;
            }
            if self.eat(tk::LP) {
                self.signed()?;
                if self.eat(tk::COMMA) {
                    self.signed()?;
                }
                e = self.expect(tk::RP)?.e;
            }
            ty = Some(self.src.get(s..e).unwrap_or_default().to_string());
        }
        actions.push(Action::Column { name, ty });
        // carglist
        loop {
            match self.peek() {
                tk::CONSTRAINT => {
                    self.i += 1;
                    self.nm()?;
                }
                tk::DEFAULT => {
                    self.i += 1;
                    let mut constant = true;
                    let text = match self.peek() {
                        tk::LP => {
                            let lp = self.expect(tk::LP)?;
                            let e = self.expr()?;
                            let rp = self.expect(tk::RP)?;
                            constant = default_is_constant(&e);
                            span(self.src, lp.e, rp.s)
                        }
                        tk::PLUS | tk::MINUS => {
                            let s = self.pos();
                            self.i += 1;
                            let t = self.term()?;
                            span(self.src, s, t.e)
                        }
                        t if Self::is_id(t) || t == tk::INDEXED => {
                            let t = self.nm()?;
                            span(self.src, t.s, t.e)
                        }
                        _ => {
                            let t = self.term()?;
                            span(self.src, t.s, t.e)
                        }
                    };
                    actions.push(Action::Default(text, constant));
                }
                tk::NULL => {
                    self.i += 1;
                    self.onconf()?;
                }
                tk::NOT if self.peek_at(1) == tk::NULL => {
                    self.i += 2;
                    let oc = self.onconf()?;
                    actions.push(Action::NotNull(oc));
                }
                tk::PRIMARY => {
                    self.i += 1;
                    self.expect(tk::KEY)?;
                    let desc = self.sortorder() == Some(true);
                    let on_error = self.onconf()?;
                    let autoinc = self.eat(tk::AUTOINCR);
                    actions.push(Action::PrimaryKey {
                        list: None,
                        on_error,
                        autoinc,
                        desc,
                    });
                }
                tk::UNIQUE => {
                    self.i += 1;
                    let on_error = self.onconf()?;
                    actions.push(Action::Unique {
                        list: None,
                        on_error,
                    });
                }
                tk::CHECK => {
                    self.i += 1;
                    self.expect(tk::LP)?;
                    let e = self.expr()?;
                    collect_check_refs(&e, &mut self.check_refs);
                    self.checks.push(e);
                    self.expect(tk::RP)?;
                }
                tk::REFERENCES => {
                    self.i += 1;
                    let to = self.nm()?;
                    let to = self.text_of(to).to_string();
                    let to_cols = self.eidlist_opt()?;
                    let flags = self.refargs()?;
                    actions.push(Action::ForeignKey {
                        from: None,
                        to,
                        to_cols,
                        flags,
                    });
                }
                tk::NOT | tk::DEFERRABLE => self.defer_subclause()?,
                tk::COLLATE => {
                    self.i += 1;
                    let t = self.tok().ok_or_else(|| syntax(""))?;
                    if !(Self::is_id(t.t) || t.t == tk::STRING) {
                        return self.err();
                    }
                    self.i += 1;
                    actions.push(Action::Collate(dequote(self.text_of(t))));
                }
                tk::GENERATED | tk::AS => {
                    if self.eat(tk::GENERATED) {
                        self.expect(tk::ALWAYS)?;
                    }
                    self.expect(tk::AS)?;
                    self.expect(tk::LP)?;
                    let e = self.expr()?;
                    collect_refs(&e, &mut self.check_refs);
                    self.gen_exprs.push(e);
                    self.expect(tk::RP)?;
                    let mut ty = None;
                    if Self::is_id(self.peek()) {
                        ty = Some(self.cur_text().to_string());
                        self.i += 1;
                    }
                    actions.push(Action::Generated(ty));
                }
                _ => break,
            }
        }
        Ok(())
    }

    /// `term ::= NULL|FLOAT|BLOB | STRING | INTEGER | CTIME_KW | QNUMBER` (the token).
    fn term(&mut self) -> PResult<Tok> {
        match self.tok() {
            Some(t)
                if matches!(
                    t.t,
                    tk::NULL
                        | tk::FLOAT
                        | tk::BLOB
                        | tk::STRING
                        | tk::INTEGER
                        | tk::CTIME_KW
                        | tk::QNUMBER
                ) =>
            {
                self.i += 1;
                Ok(t)
            }
            _ => self.err(),
        }
    }

    /// `signed ::= plus_num | minus_num`.
    fn signed(&mut self) -> PResult<()> {
        if !self.eat(tk::PLUS) {
            self.eat(tk::MINUS);
        }
        match self.peek() {
            tk::INTEGER | tk::FLOAT => {
                self.i += 1;
                Ok(())
            }
            _ => self.err(),
        }
    }

    /// `sortorder`: Some(true) for DESC, Some(false) for ASC, None when absent.
    fn sortorder(&mut self) -> Option<bool> {
        if self.eat(tk::ASC) {
            Some(false)
        } else if self.eat(tk::DESC) {
            Some(true)
        } else {
            None
        }
    }

    /// `onconf ::= . | ON CONFLICT resolvetype`.
    fn onconf(&mut self) -> PResult<u8> {
        if self.peek() == tk::ON && self.peek_at(1) == tk::CONFLICT {
            self.i += 2;
            return self.resolvetype();
        }
        Ok(oe::DEFAULT)
    }

    fn resolvetype(&mut self) -> PResult<u8> {
        let r = match self.peek() {
            tk::ROLLBACK => oe::ROLLBACK,
            tk::ABORT => oe::ABORT,
            tk::FAIL => oe::FAIL,
            tk::IGNORE => oe::IGNORE,
            tk::REPLACE => oe::REPLACE,
            _ => return self.err(),
        };
        self.i += 1;
        Ok(r)
    }

    /// `refargs`: the ON DELETE / ON UPDATE actions packed as SQLite does.
    fn refargs(&mut self) -> PResult<u32> {
        let mut flags: u32 = 0;
        loop {
            if self.eat(tk::MATCH) {
                self.nm()?;
                continue;
            }
            if self.peek() == tk::ON {
                let (value, mask) = match self.peek_at(1) {
                    tk::INSERT => {
                        self.i += 2;
                        self.refact()?;
                        (0, 0)
                    }
                    tk::DELETE => {
                        self.i += 2;
                        (u32::from(self.refact()?), 0xff)
                    }
                    tk::UPDATE => {
                        self.i += 2;
                        (u32::from(self.refact()?) << 8, 0xff00)
                    }
                    _ => {
                        // refarg ::= ON INSERT|DELETE|UPDATE ...: the token after ON is wrong.
                        self.i += 1;
                        return self.err();
                    }
                };
                flags = (flags & !mask) | value;
                continue;
            }
            break;
        }
        Ok(flags)
    }

    fn refact(&mut self) -> PResult<u8> {
        let r = match self.peek() {
            tk::SET => {
                self.i += 1;
                match self.peek() {
                    tk::NULL => oe::SET_NULL,
                    tk::DEFAULT => oe::SET_DFLT,
                    _ => return self.err(),
                }
            }
            tk::CASCADE => oe::CASCADE,
            tk::RESTRICT => oe::RESTRICT,
            tk::NO => {
                self.i += 1;
                if self.peek() != tk::ACTION {
                    return self.err();
                }
                oe::NONE
            }
            _ => return self.err(),
        };
        self.i += 1;
        Ok(r)
    }

    fn defer_subclause(&mut self) -> PResult<()> {
        self.eat(tk::NOT);
        self.expect(tk::DEFERRABLE)?;
        if self.eat(tk::INITIALLY) && !self.eat(tk::DEFERRED) {
            self.expect(tk::IMMEDIATE)?;
        }
        Ok(())
    }

    /// `eidlist_opt ::= . | LP eidlist RP` (names dequoted).
    fn eidlist_opt(&mut self) -> PResult<Option<Vec<String>>> {
        if self.peek() != tk::LP {
            return Ok(None);
        }
        Ok(Some(self.eidlist()?))
    }

    fn eidlist(&mut self) -> PResult<Vec<String>> {
        self.expect(tk::LP)?;
        let mut v = Vec::new();
        loop {
            v.push(self.nm_text()?);
            if self.eat(tk::COLLATE) {
                let t = self.tok().ok_or_else(|| syntax(""))?;
                if !(Self::is_id(t.t) || t.t == tk::STRING) {
                    return self.err();
                }
                self.i += 1;
            }
            self.sortorder();
            if !self.eat(tk::COMMA) {
                break;
            }
        }
        self.expect(tk::RP)?;
        Ok(v)
    }

    fn table_constraint(&mut self, actions: &mut Vec<Action>) -> PResult<()> {
        match self.peek() {
            tk::CONSTRAINT => {
                self.i += 1;
                self.nm()?;
            }
            tk::PRIMARY => {
                self.i += 1;
                self.expect(tk::KEY)?;
                self.expect(tk::LP)?;
                let list = self.sortlist()?;
                let autoinc = self.eat(tk::AUTOINCR);
                self.expect(tk::RP)?;
                let on_error = self.onconf()?;
                actions.push(Action::PrimaryKey {
                    list: Some(list),
                    on_error,
                    autoinc,
                    desc: false,
                });
            }
            tk::UNIQUE => {
                self.i += 1;
                self.expect(tk::LP)?;
                let list = self.sortlist()?;
                self.expect(tk::RP)?;
                let on_error = self.onconf()?;
                actions.push(Action::Unique {
                    list: Some(list),
                    on_error,
                });
            }
            tk::CHECK => {
                self.i += 1;
                self.expect(tk::LP)?;
                let e = self.expr()?;
                collect_check_refs(&e, &mut self.check_refs);
                self.checks.push(e);
                self.expect(tk::RP)?;
                self.onconf()?;
            }
            tk::FOREIGN => {
                self.i += 1;
                self.expect(tk::KEY)?;
                let from = self.eidlist()?;
                self.expect(tk::REFERENCES)?;
                let to = self.nm()?;
                let to = self.text_of(to).to_string();
                let to_cols = self.eidlist_opt()?;
                let flags = self.refargs()?;
                if matches!(self.peek(), tk::NOT | tk::DEFERRABLE) {
                    self.defer_subclause()?;
                }
                actions.push(Action::ForeignKey {
                    from: Some(from),
                    to,
                    to_cols,
                    flags,
                });
            }
            _ => return self.err(),
        }
        Ok(())
    }

    /// `sortlist ::= expr sortorder nulls (COMMA ...)*`.
    pub fn sortlist(&mut self) -> PResult<Vec<SortItem>> {
        let mut v = Vec::new();
        loop {
            let expr = self.expr()?;
            let desc = self.sortorder() == Some(true);
            let mut nulls = false;
            let mut bignull = false;
            if self.eat(tk::NULLS) {
                // sqlite3ExprListSetSortOrder: BIGNULL when the NULLS order differs from
                // the sort order (NULLS FIRST is SQLITE_SO_ASC, NULLS LAST SQLITE_SO_DESC).
                let last = if self.eat(tk::FIRST) {
                    false
                } else {
                    self.expect(tk::LAST)?;
                    true
                };
                nulls = true;
                bignull = last != desc;
            }
            v.push(SortItem {
                expr,
                desc,
                nulls,
                bignull,
                order_by_col: 0,
            });
            if !self.eat(tk::COMMA) {
                break;
            }
        }
        Ok(v)
    }

    // ------------------------------------------------------------------ CREATE VIRTUAL TABLE

    fn create_vtab(&mut self) -> PResult<Stmt> {
        self.expect(tk::VIRTUAL)?;
        self.expect(tk::TABLE)?;
        self.if_not_exists()?;
        let (name, db) = self.two_part_name()?;
        self.expect(tk::USING)?;
        let raw = self.last_raw.clone();
        let module = self.nm_text()?;
        self.last_raw = raw;
        self.set_header("table", &name, &db);
        let mut args = Vec::new();
        if self.eat(tk::LP) {
            // vtabarglist: arguments are the text from their first to their last token;
            // an empty argument adds nothing (addArgumentToVtab).
            let mut first: Option<usize> = None;
            let mut last = 0;
            let mut depth = 0u32;
            loop {
                let Some(t) = self.tok() else {
                    return self.err();
                };
                match t.t {
                    tk::SEMI | tk::ILLEGAL => return self.err(),
                    tk::COMMA | tk::RP if depth == 0 => {
                        if let Some(f) = first.take() {
                            args.push(self.src.get(f..last).unwrap_or_default().to_string());
                        }
                        self.i += 1;
                        if t.t == tk::RP {
                            break;
                        }
                        continue;
                    }
                    tk::LP => depth += 1,
                    tk::RP => depth -= 1,
                    _ => {}
                }
                if first.is_none() {
                    first = Some(t.s);
                }
                last = t.e;
                self.i += 1;
            }
        }
        Ok(Stmt::Virtual {
            name,
            db,
            module,
            args,
        })
    }

    // ------------------------------------------------------------------ CREATE VIEW

    fn create_view(&mut self, temp: bool) -> PResult<Stmt> {
        self.expect(tk::VIEW)?;
        self.if_not_exists()?;
        let (name, db) = self.two_part_name()?;
        let raw = self.last_raw.clone();
        let cols = self.eidlist_opt()?;
        self.expect(tk::AS)?;
        let select = self.select()?;
        if self.n_var > 0 {
            return Err("parameters are not allowed in views".into());
        }
        self.last_raw = raw;
        Ok(Stmt::View {
            name,
            db,
            temp,
            cols,
            select: Box::new(select),
        })
    }

    // ------------------------------------------------------------------ CREATE INDEX

    fn create_index(&mut self) -> PResult<Stmt> {
        let unique = self.eat(tk::UNIQUE);
        self.expect(tk::INDEX)?;
        self.if_not_exists()?;
        let (name, db) = self.two_part_name()?;
        self.expect(tk::ON)?;
        let table = self.nm_text()?;
        self.expect(tk::LP)?;
        let items = self.sortlist()?;
        self.expect(tk::RP)?;
        let partial = if self.eat(tk::WHERE) {
            Some(self.expr()?)
        } else {
            None
        };
        Ok(Stmt::Index {
            name,
            db,
            table,
            unique,
            items,
            partial,
        })
    }

    // ------------------------------------------------------------------ CREATE TRIGGER

    fn create_trigger(&mut self) -> PResult<Stmt> {
        self.expect(tk::TRIGGER)?;
        self.if_not_exists()?;
        let (name, db) = self.two_part_name()?;
        let name_raw = self.last_raw.clone();
        let mut instead = false;
        let after = self.peek() == tk::AFTER;
        // trigger_time
        match self.peek() {
            tk::BEFORE | tk::AFTER => self.i += 1,
            tk::INSTEAD => {
                self.i += 1;
                self.expect(tk::OF)?;
                instead = true;
            }
            _ => {}
        }
        // trigger_event
        match self.peek() {
            tk::DELETE | tk::INSERT => self.i += 1,
            tk::UPDATE => {
                self.i += 1;
                if self.eat(tk::OF) {
                    self.idlist()?;
                }
            }
            _ => return self.err(),
        }
        self.expect(tk::ON)?;
        let (table, table_db) = self.two_part_name()?;
        if self.eat(tk::FOR) {
            self.expect(tk::EACH)?;
            self.expect(tk::ROW)?;
        }
        if self.eat(tk::WHEN) {
            self.expr()?;
        }
        // sqlite3BeginTrigger runs before the body.
        if self.peek() == tk::BEGIN {
            let raw = self.last_raw.clone();
            self.last_raw = name_raw.clone();
            self.set_header("trigger", &name, &db);
            self.last_raw = raw;
        }
        self.expect(tk::BEGIN)?;
        self.in_trigger = true;
        loop {
            self.trigger_cmd()?;
            self.expect(tk::SEMI)?;
            if self.peek() == tk::END {
                break;
            }
        }
        self.expect(tk::END)?;
        self.in_trigger = false;
        self.last_raw = name_raw;
        Ok(Stmt::Trigger {
            name,
            db,
            table,
            table_db,
            instead,
            after,
        })
    }

    fn idlist(&mut self) -> PResult<Vec<String>> {
        let mut v = vec![self.nm_text()?];
        while self.eat(tk::COMMA) {
            v.push(self.nm_text()?);
        }
        Ok(v)
    }

    /// `xfullname` inside a trigger: qualified names are an error there.
    fn trigger_target(&mut self) -> PResult<()> {
        self.nm()?;
        if self.peek() == tk::DOT {
            return Err("qualified table names are not allowed on INSERT, UPDATE, and DELETE statements within triggers".into());
        }
        if self.eat(tk::AS) {
            self.nm()?;
        }
        Ok(())
    }

    fn tridxby(&mut self) -> PResult<()> {
        if self.peek() == tk::INDEXED || (self.peek() == tk::NOT && self.peek_at(1) == tk::INDEXED)
        {
            return Err("the INDEXED BY clause is not allowed on UPDATE or DELETE statements within triggers".into());
        }
        Ok(())
    }

    fn setlist(&mut self) -> PResult<()> {
        loop {
            if self.eat(tk::LP) {
                self.idlist()?;
                self.expect(tk::RP)?;
            } else {
                self.nm()?;
            }
            self.expect(tk::EQ)?;
            self.expr()?;
            if !self.eat(tk::COMMA) {
                break;
            }
        }
        Ok(())
    }

    fn trigger_cmd(&mut self) -> PResult<()> {
        match self.peek() {
            tk::UPDATE => {
                self.i += 1;
                if self.eat(tk::OR) {
                    self.resolvetype()?;
                }
                self.trigger_target()?;
                self.tridxby()?;
                self.expect(tk::SET)?;
                self.setlist()?;
                if self.eat(tk::FROM) {
                    self.seltablist()?;
                }
                if self.eat(tk::WHERE) {
                    self.expr()?;
                }
                self.no_returning()
            }
            tk::DELETE => {
                self.i += 1;
                self.expect(tk::FROM)?;
                self.trigger_target()?;
                self.tridxby()?;
                if self.eat(tk::WHERE) {
                    self.expr()?;
                }
                self.no_returning()
            }
            tk::INSERT | tk::REPLACE => {
                if self.eat(tk::INSERT) {
                    if self.eat(tk::OR) {
                        self.resolvetype()?;
                    }
                } else {
                    self.i += 1;
                }
                self.expect(tk::INTO)?;
                self.trigger_target()?;
                if self.peek() == tk::LP
                    && !matches!(self.peek_at(1), tk::SELECT | tk::WITH | tk::VALUES)
                {
                    self.expect(tk::LP)?;
                    self.idlist()?;
                    self.expect(tk::RP)?;
                }
                self.select()?;
                self.upsert()
            }
            _ => {
                self.select()?;
                Ok(())
            }
        }
    }

    fn no_returning(&mut self) -> PResult<()> {
        if self.peek() == tk::RETURNING {
            return Err("cannot use RETURNING in a trigger".into());
        }
        Ok(())
    }

    fn upsert(&mut self) -> PResult<()> {
        loop {
            if self.peek() == tk::RETURNING {
                return Err("cannot use RETURNING in a trigger".into());
            }
            if !(self.peek() == tk::ON && self.peek_at(1) == tk::CONFLICT) {
                return Ok(());
            }
            self.i += 2;
            let mut target = false;
            if self.eat(tk::LP) {
                self.sortlist()?;
                self.expect(tk::RP)?;
                if self.eat(tk::WHERE) {
                    self.expr()?;
                }
                target = true;
            }
            self.expect(tk::DO)?;
            if self.eat(tk::NOTHING) {
            } else {
                self.expect(tk::UPDATE)?;
                self.expect(tk::SET)?;
                self.setlist()?;
                if self.eat(tk::WHERE) {
                    self.expr()?;
                }
            }
            if !target {
                return self.no_returning();
            }
        }
    }

    // ------------------------------------------------------------------ SELECT

    /// `select ::= [WITH [RECURSIVE] wqlist] selectnowith`.
    pub fn select(&mut self) -> PResult<Select> {
        self.enter()?;
        let r = self.select_inner();
        self.leave();
        r
    }

    fn select_inner(&mut self) -> PResult<Select> {
        let mut with = None;
        if self.eat(tk::WITH) {
            self.eat(tk::RECURSIVE);
            let mut ctes: Vec<Cte> = Vec::new();
            loop {
                let name = self.nm_text()?;
                let cols = self.eidlist_opt()?;
                self.expect(tk::AS)?;
                let materialized = self.eat(tk::MATERIALIZED);
                if !materialized && self.eat(tk::NOT) {
                    self.expect(tk::MATERIALIZED)?;
                }
                self.expect(tk::LP)?;
                let select = self.select()?;
                self.expect(tk::RP)?;
                if ctes.iter().any(|c| c.name.eq_ignore_ascii_case(&name)) {
                    return Err(format!("duplicate WITH table name: {name}"));
                }
                ctes.push(Cte {
                    name,
                    cols,
                    select,
                    materialized,
                });
                if !self.eat(tk::COMMA) {
                    break;
                }
            }
            with = Some(ctes);
        }
        let mut sel = self.oneselect()?;
        let mut count = 1u32;
        loop {
            let op = match (self.peek(), self.peek_at(1)) {
                (tk::UNION, tk::ALL) => {
                    self.i += 2;
                    tk::ALL
                }
                (tk::UNION, _) => {
                    self.i += 1;
                    tk::UNION
                }
                (tk::EXCEPT, _) | (tk::INTERSECT, _) => {
                    let t = self.peek();
                    self.i += 1;
                    t
                }
                _ => break,
            };
            if sel.order_by.is_some() || sel.limit.is_some() {
                let what = if sel.order_by.is_some() {
                    "ORDER BY"
                } else {
                    "LIMIT"
                };
                let opname = match op {
                    tk::ALL => "UNION ALL",
                    tk::UNION => "UNION",
                    tk::EXCEPT => "EXCEPT",
                    _ => "INTERSECT",
                };
                return Err(format!(
                    "{what} clause should come after {opname} not before"
                ));
            }
            let mut right = self.oneselect()?;
            if right.prior.is_some() {
                // A multi-row VALUES on the right of a compound operator becomes
                // `SELECT * FROM (VALUES ...)`.
                right = Select {
                    op: tk::SELECT,
                    elist: vec![Item {
                        expr: Expr::new(tk::ASTERISK, ""),
                        ..Default::default()
                    }],
                    src: vec![SrcItem {
                        subquery: Some(Box::new(right)),
                        ..Default::default()
                    }],
                    sel_id: self.new_sel_id(),
                    ..Default::default()
                };
            }
            count += 1;
            right.op = op;
            right.prior = Some(Box::new(sel));
            sel = right;
        }
        // parserDoubleLinkSelect: the chain (multi-row VALUES included) may have at most
        // SQLITE_MAX_COMPOUND_SELECT terms unless its head is a VALUES row.
        let mut n = 1u32;
        let mut p = sel.prior.as_deref();
        while let Some(x) = p {
            n += 1;
            p = x.prior.as_deref();
        }
        if n > 500 && sel.flags & (sf::VALUES | sf::MULTI_VALUE) == 0 {
            return Err("too many terms in compound SELECT".into());
        }
        let _ = count;
        sel.with = with;
        Ok(sel)
    }

    fn oneselect(&mut self) -> PResult<Select> {
        if self.peek() == tk::VALUES {
            return self.values();
        }
        self.expect(tk::SELECT)?;
        let mut sel = Select {
            op: tk::SELECT,
            ..Default::default()
        };
        if self.eat(tk::DISTINCT) {
            sel.distinct = true;
            sel.flags |= sf::DISTINCT;
        } else {
            self.eat(tk::ALL);
        }
        sel.elist = self.selcollist()?;
        if self.eat(tk::FROM) {
            sel.src = self.seltablist()?;
        }
        if self.eat(tk::WHERE) {
            sel.where_ = Some(self.expr()?);
        }
        if self.peek() == tk::GROUP {
            self.i += 1;
            self.expect(tk::BY)?;
            let mut v = Vec::new();
            loop {
                v.push(Item {
                    expr: self.expr()?,
                    ..Default::default()
                });
                if !self.eat(tk::COMMA) {
                    break;
                }
            }
            sel.group_by = Some(v);
        }
        if self.eat(tk::HAVING) {
            sel.having = Some(self.expr()?);
        }
        if self.eat(tk::WINDOW) {
            loop {
                let t = self.nm()?;
                let name = self.text_of(t).to_string();
                self.expect(tk::AS)?;
                self.expect(tk::LP)?;
                let mut w = self.window()?;
                self.expect(tk::RP)?;
                w.name = Some(name);
                sel.win_defn.push(w);
                if !self.eat(tk::COMMA) {
                    break;
                }
            }
        }
        if self.peek() == tk::ORDER {
            self.i += 1;
            self.expect(tk::BY)?;
            sel.order_by = Some(self.sortlist()?);
        }
        if self.eat(tk::LIMIT) {
            let a = self.expr()?;
            if self.eat(tk::OFFSET) {
                sel.limit = Some(a);
                sel.offset = Some(self.expr()?);
            } else if self.eat(tk::COMMA) {
                // LIMIT offset, limit
                sel.offset = Some(a);
                sel.limit = Some(self.expr()?);
            } else {
                sel.limit = Some(a);
            }
        }
        sel.sel_id = self.new_sel_id();
        Ok(sel)
    }

    fn values(&mut self) -> PResult<Select> {
        self.expect(tk::VALUES)?;
        let mut rows: Vec<(Vec<Expr>, u32)> = Vec::new();
        loop {
            self.expect(tk::LP)?;
            let mut row = Vec::new();
            loop {
                row.push(self.expr()?);
                if !self.eat(tk::COMMA) {
                    break;
                }
            }
            self.expect(tk::RP)?;
            let id = self.new_sel_id();
            rows.push((row, id));
            if !self.eat(tk::COMMA) {
                break;
            }
        }
        // `values` + `mvalues` (sqlite3MultiValues): while the schema is loaded
        // (db->init.busy) the rows become a UNION ALL chain of SF_Values SELECTs; the head
        // (the last row) alone keeps SF_MultiValue.
        let mut sel: Option<Select> = None;
        for (row, sel_id) in rows {
            let elist = row
                .into_iter()
                .map(|expr| Item {
                    expr,
                    ..Default::default()
                })
                .collect();
            sel = Some(match sel {
                None => Select {
                    op: tk::SELECT,
                    elist,
                    flags: sf::VALUES,
                    sel_id,
                    ..Default::default()
                },
                Some(mut left) => {
                    let mut f = sf::VALUES | sf::MULTI_VALUE;
                    if left.prior.is_some() {
                        f &= left.flags;
                    }
                    left.flags &= !sf::MULTI_VALUE;
                    Select {
                        op: tk::ALL,
                        elist,
                        flags: f,
                        prior: Some(Box::new(left)),
                        sel_id,
                        ..Default::default()
                    }
                }
            });
        }
        Ok(sel.unwrap_or_default())
    }

    fn selcollist(&mut self) -> PResult<Vec<Item>> {
        let mut v = Vec::new();
        loop {
            let s = self.pos();
            if self.eat(tk::STAR) {
                v.push(Item {
                    expr: Expr::new(tk::ASTERISK, ""),
                    ..Default::default()
                });
            } else if Self::is_nm(self.peek())
                && self.peek_at(1) == tk::DOT
                && self.peek_at(2) == tk::STAR
            {
                let t = self.nm()?;
                self.i += 2;
                let left = Expr::new(tk::ID, dequote(self.text_of(t)));
                v.push(Item {
                    expr: Expr::binary(tk::DOT, left, Expr::new(tk::ASTERISK, "")),
                    ..Default::default()
                });
            } else {
                let expr = self.expr()?;
                let e = self.pos();
                let mut item = Item {
                    expr,
                    ..Default::default()
                };
                if self.eat(tk::AS) {
                    item.ename = Some(self.nm_text()?);
                    item.ename_kind = ENAME_NAME;
                } else if Self::is_id(self.peek()) || self.peek() == tk::STRING {
                    item.ename = Some(dequote(self.cur_text()));
                    item.ename_kind = ENAME_NAME;
                    self.i += 1;
                } else {
                    item.ename = Some(span(self.src, s, e));
                    item.ename_kind = ENAME_SPAN;
                }
                v.push(item);
            }
            if !self.eat(tk::COMMA) {
                break;
            }
        }
        Ok(v)
    }

    /// `seltablist`.
    fn seltablist(&mut self) -> PResult<Vec<SrcItem>> {
        let mut items: Vec<SrcItem> = Vec::new();
        let mut jointype = 0u8;
        loop {
            let mut item = SrcItem::default();
            let mut flatten: Option<Vec<SrcItem>> = None;
            if self.peek() == tk::LP {
                self.i += 1;
                if matches!(self.peek(), tk::SELECT | tk::WITH | tk::VALUES) {
                    item.subquery = Some(Box::new(self.select()?));
                    self.expect(tk::RP)?;
                } else {
                    self.enter()?;
                    let inner = self.seltablist();
                    self.leave();
                    let inner = inner?;
                    self.expect(tk::RP)?;
                    flatten = Some(inner);
                }
            } else {
                let (name, db) = self.two_part_name()?;
                item.name = Some(name);
                item.db = db;
                if self.eat(tk::LP) {
                    let mut args = Vec::new();
                    if self.peek() != tk::RP {
                        loop {
                            args.push(self.expr()?);
                            if !self.eat(tk::COMMA) {
                                break;
                            }
                        }
                    }
                    self.expect(tk::RP)?;
                    item.func_args = Some(args);
                }
            }
            // as
            if self.eat(tk::AS) {
                item.alias = Some(self.nm_text()?);
            } else if Self::is_id(self.peek()) || self.peek() == tk::STRING {
                item.alias = Some(dequote(self.cur_text()));
                self.i += 1;
            }
            // indexed_by (plain table names only)
            if item.name.is_some() && item.func_args.is_none() {
                if self.peek() == tk::INDEXED {
                    self.i += 1;
                    self.expect(tk::BY)?;
                    item.indexed_by = Some(self.nm_text()?);
                } else if self.peek() == tk::NOT && self.peek_at(1) == tk::INDEXED {
                    self.i += 2;
                    item.not_indexed = true;
                }
            }
            // on_using
            if self.eat(tk::ON) {
                item.on = Some(self.expr()?);
            } else if self.eat(tk::USING) {
                self.expect(tk::LP)?;
                item.using = Some(self.idlist()?);
                self.expect(tk::RP)?;
            }
            if items.is_empty() && (item.on.is_some() || item.using.is_some()) {
                return Err(format!(
                    "a JOIN clause is required before {}",
                    if item.on.is_some() { "ON" } else { "USING" }
                ));
            }
            if let Some(inner) = flatten {
                if items.is_empty()
                    && item.alias.is_none()
                    && item.on.is_none()
                    && item.using.is_none()
                {
                    // `FROM (a JOIN b)` as the first term is just `FROM a JOIN b`.
                    items = inner;
                } else if inner.len() == 1 {
                    let mut it = inner.into_iter().next().unwrap_or_default();
                    // The new term takes the outer alias only (the inner one is dropped).
                    it.alias = item.alias.take();
                    it.indexed_by = None;
                    it.not_indexed = false;
                    it.on = item.on.take();
                    it.using = item.using.take();
                    it.jointype = jointype;
                    items.push(it);
                } else {
                    item.nested_from = true;
                    item.subquery = Some(Box::new(Select {
                        op: tk::SELECT,
                        elist: vec![Item {
                            expr: Expr::new(tk::ASTERISK, ""),
                            ..Default::default()
                        }],
                        src: inner,
                        flags: sf::NESTED_FROM,
                        sel_id: self.new_sel_id(),
                        ..Default::default()
                    }));
                    item.jointype = jointype;
                    items.push(item);
                }
            } else {
                item.jointype = jointype;
                items.push(item);
            }
            // joinop
            if self.eat(tk::COMMA) || self.eat(tk::JOIN) {
                jointype = jt::INNER;
                continue;
            }
            if self.peek() == tk::JOIN_KW {
                let a = self.nm()?;
                let mut names = vec![self.text_of(a)];
                for _ in 0..2 {
                    if self.peek() == tk::JOIN {
                        break;
                    }
                    let b = self.nm()?;
                    names.push(self.text_of(b));
                }
                self.expect(tk::JOIN)?;
                jointype = join_type(&names)?;
                continue;
            }
            break;
        }
        // sqlite3SrcListShiftJoinType: the join type of each item is that of the operator to its
        // left (already so here); RIGHT joins mark every item to their left with JT_LTORJ.
        let mut ltorj = false;
        for k in (0..items.len()).rev() {
            if let Some(it) = items.get_mut(k) {
                if ltorj {
                    it.jointype |= jt::LTORJ;
                }
                if it.jointype & jt::RIGHT != 0 {
                    ltorj = true;
                }
            }
        }
        if let Some(first) = items.first_mut() {
            first.jointype = if ltorj { jt::LTORJ } else { 0 };
        }
        Ok(items)
    }

    /// `window ::= [nm] [PARTITION BY nexprlist] [ORDER BY sortlist] frame_opt`.
    fn window(&mut self) -> PResult<Window> {
        let mut w = Window::default();
        if Self::is_nm(self.peek())
            && !matches!(
                self.peek(),
                tk::RANGE | tk::ROWS | tk::GROUPS | tk::PARTITION
            )
        {
            let t = self.nm()?;
            w.base = Some(self.text_of(t).to_string());
        }
        if self.peek() == tk::PARTITION {
            self.i += 1;
            self.expect(tk::BY)?;
            let mut v = Vec::new();
            loop {
                v.push(self.expr()?);
                if !self.eat(tk::COMMA) {
                    break;
                }
            }
            w.partition = Some(v);
        }
        if self.peek() == tk::ORDER {
            self.i += 1;
            self.expect(tk::BY)?;
            w.order_by = Some(self.sortlist()?);
        }
        w.implicit_frame = true;
        if matches!(self.peek(), tk::RANGE | tk::ROWS | tk::GROUPS) {
            w.implicit_frame = false;
            w.frame_type = self.peek();
            self.i += 1;
            if self.eat(tk::BETWEEN) {
                let (k, e) = self.frame_bound(true)?;
                w.e_start = k;
                w.start = e;
                self.expect(tk::AND)?;
                let (k, e) = self.frame_bound(false)?;
                w.e_end = k;
                w.end = e;
            } else {
                let (k, e) = self.frame_bound(true)?;
                w.e_start = k;
                w.start = e;
                w.e_end = tk::CURRENT;
            }
            if self.eat(tk::EXCLUDE) {
                match self.peek() {
                    tk::NO => {
                        self.i += 1;
                        self.expect(tk::OTHERS)?;
                    }
                    tk::CURRENT => {
                        self.i += 1;
                        self.expect(tk::ROW)?;
                        w.e_exclude = tk::CURRENT;
                    }
                    tk::GROUP | tk::TIES => {
                        w.e_exclude = self.peek();
                        self.i += 1;
                    }
                    _ => return self.err(),
                }
            }
        }
        Ok(w)
    }

    /// One frame bound: its kind (`TK_UNBOUNDED`, `TK_CURRENT`, `TK_PRECEDING`,
    /// `TK_FOLLOWING`) and offset expression.
    fn frame_bound(&mut self, start: bool) -> PResult<(u8, Option<Box<Expr>>)> {
        if self.peek() == tk::UNBOUNDED {
            self.i += 1;
            if start {
                self.expect(tk::PRECEDING)?;
                return Ok((tk::UNBOUNDED, None));
            }
            self.expect(tk::FOLLOWING)?;
            return Ok((tk::UNBOUNDED, None));
        }
        if self.peek() == tk::CURRENT && self.peek_at(1) == tk::ROW {
            self.i += 2;
            return Ok((tk::CURRENT, None));
        }
        let e = self.expr()?;
        let kind = if self.eat(tk::PRECEDING) {
            tk::PRECEDING
        } else {
            self.expect(tk::FOLLOWING)?;
            tk::FOLLOWING
        };
        Ok((kind, Some(Box::new(e))))
    }

    // ------------------------------------------------------------------ expressions

    pub fn expr(&mut self) -> PResult<Expr> {
        let e = self.expr_prec(0)?;
        // sqlite3ExprCheckHeight as the tree is built (sqlite3PExpr and friends).
        if crate::ast::expr_height(&e) > crate::ast::MAX_EXPR_DEPTH {
            return Err(format!(
                "Expression tree is too large (maximum depth {})",
                crate::ast::MAX_EXPR_DEPTH
            ));
        }
        Ok(e)
    }

    fn expr_prec(&mut self, min: u8) -> PResult<Expr> {
        self.enter()?;
        let r = self.expr_prec_inner(min);
        self.leave();
        r
    }

    fn expr_prec_inner(&mut self, min: u8) -> PResult<Expr> {
        let mut lhs = self.unary()?;
        loop {
            let t = self.peek();
            // level 4 postfix and keyword operators
            let not = t == tk::NOT;
            let t2 = if not { self.peek_at(1) } else { t };
            if min <= 4 {
                match t2 {
                    tk::LIKE_KW | tk::MATCH => {
                        let op = self.toks.get(self.i + usize::from(not)).copied();
                        self.i += 1 + usize::from(not);
                        let rhs = self.expr_prec(5)?;
                        let mut args = vec![rhs, lhs];
                        if self.eat(tk::ESCAPE) {
                            args.push(self.expr_prec(5)?);
                        }
                        let name = op.map(|o| self.text_of(o)).unwrap_or("");
                        let mut f = Expr::new(tk::FUNCTION, name);
                        f.list = Some(args);
                        f.flags |= ep::INFIX_FUNC | ep::HAS_FUNC;
                        f.propagate_list();
                        lhs = if not { Expr::unary(tk::NOT, f) } else { f };
                        continue;
                    }
                    tk::BETWEEN => {
                        self.i += 1 + usize::from(not);
                        let a = self.expr_prec(3)?;
                        self.expect(tk::AND)?;
                        let b = self.expr_prec(5)?;
                        let mut e = Expr::unary(tk::BETWEEN_E, lhs);
                        e.list = Some(vec![a, b]);
                        e.propagate_list();
                        lhs = if not { Expr::unary(tk::NOT, e) } else { e };
                        continue;
                    }
                    tk::IN => {
                        self.i += 1 + usize::from(not);
                        lhs = self.in_rhs(lhs, not)?;
                        continue;
                    }
                    tk::NULL if not => {
                        self.i += 2;
                        lhs = Expr::unary(tk::NOTNULL, lhs);
                        continue;
                    }
                    _ => {}
                }
                if t == tk::ISNULL || t == tk::NOTNULL {
                    self.i += 1;
                    lhs = Expr::unary(t, lhs);
                    continue;
                }
                if t == tk::IS {
                    self.i += 1;
                    let mut op = tk::IS;
                    if self.eat(tk::NOT) {
                        op = tk::ISNOT;
                        if self.eat(tk::DISTINCT) {
                            self.expect(tk::FROM)?;
                            op = tk::IS;
                        }
                    } else if self.eat(tk::DISTINCT) {
                        self.expect(tk::FROM)?;
                        op = tk::ISNOT;
                    }
                    let rhs = self.expr_prec(5)?;
                    // binaryToUnaryIfNull
                    lhs = if rhs.op == tk::NULL {
                        Expr::unary(
                            if op == tk::IS {
                                tk::ISNULL
                            } else {
                                tk::NOTNULL
                            },
                            lhs,
                        )
                    } else {
                        Expr::binary(op, lhs, rhs)
                    };
                    continue;
                }
            }
            if t == tk::COLLATE && min <= 11 {
                self.i += 1;
                let c = self.tok().ok_or_else(|| syntax(""))?;
                if !(Self::is_id(c.t) || c.t == tk::STRING) {
                    return self.err();
                }
                self.i += 1;
                let mut e = Expr::new(tk::COLLATE_E, dequote(self.text_of(c)));
                e.left = Some(Box::new(lhs));
                e.flags = ep::COLLATE;
                lhs = e;
                continue;
            }
            let prec = match t {
                tk::OR => 1,
                tk::AND => 2,
                tk::NE | tk::EQ => 4,
                tk::GT | tk::LE | tk::LT | tk::GE => 5,
                tk::BITAND | tk::BITOR | tk::LSHIFT | tk::RSHIFT => 7,
                tk::PLUS | tk::MINUS => 8,
                tk::STAR | tk::SLASH | tk::REM => 9,
                tk::CONCAT | tk::PTR => 10,
                _ => break,
            };
            if prec < min.max(1) {
                break;
            }
            let op_tok = self.tok();
            self.i += 1;
            let rhs = self.expr_prec(prec + 1)?;
            if t == tk::AND {
                lhs = expr_and(lhs, rhs);
            } else if t == tk::PTR {
                let name = op_tok.map(|o| self.text_of(o)).unwrap_or("");
                let mut f = Expr::new(tk::FUNCTION, name);
                f.list = Some(vec![lhs, rhs]);
                f.flags |= ep::INFIX_FUNC | ep::HAS_FUNC;
                f.propagate_list();
                lhs = f;
            } else {
                lhs = Expr::binary(t, lhs, rhs);
            }
        }
        Ok(lhs)
    }

    fn in_rhs(&mut self, lhs: Expr, not: bool) -> PResult<Expr> {
        let e = if self.eat(tk::LP) {
            if matches!(self.peek(), tk::SELECT | tk::WITH | tk::VALUES) {
                let s = self.select()?;
                self.expect(tk::RP)?;
                let mut e = Expr::unary(tk::IN_E, lhs);
                e.select = Some(Box::new(s));
                e
            } else if self.eat(tk::RP) {
                // `x IN ()` is the constant false (`x NOT IN ()` true); x is dropped unless it
                // contains a function (which might be an aggregate).
                let b = truefalse(not);
                if !lhs.has(ep::HAS_FUNC) {
                    return Ok(b);
                }
                return Ok(Expr::binary(if not { tk::OR } else { tk::AND }, b, lhs));
            } else {
                let mut v = Vec::new();
                loop {
                    v.push(self.expr()?);
                    if !self.eat(tk::COMMA) {
                        break;
                    }
                }
                self.expect(tk::RP)?;
                if v.len() == 1 {
                    let mut rhs = v.pop().unwrap_or_default();
                    if rhs.op != tk::COLLATE_E && constant_walk(&mut rhs) && lhs.op != tk::VECTOR {
                        let e = Expr::binary(tk::EQ, lhs, Expr::unary(tk::UPLUS, rhs));
                        return Ok(if not { Expr::unary(tk::NOT, e) } else { e });
                    }
                    if rhs.op == tk::SELECT_E {
                        let mut e = Expr::unary(tk::IN_E, lhs);
                        e.select = rhs.select.take();
                        return Ok(if not { Expr::unary(tk::NOT, e) } else { e });
                    }
                    v.push(rhs);
                }
                if lhs.op == tk::VECTOR {
                    // sqlite3ExprListToValues: `(a, b) IN ((1, 2), (3, 4))` is
                    // `(a, b) IN (VALUES (1, 2) UNION ALL VALUES (3, 4))`.
                    let n_elem = lhs.list.as_ref().map(Vec::len).unwrap_or(0);
                    let mut chain: Option<Select> = None;
                    for x in v {
                        let n = if x.op == tk::VECTOR {
                            x.list.as_ref().map(Vec::len).unwrap_or(0)
                        } else {
                            1
                        };
                        if n != n_elem {
                            return Err(format!(
                                "IN(...) element has {n} term{} - expected {n_elem}",
                                if n > 1 { "s" } else { "" }
                            ));
                        }
                        let elist = x
                            .list
                            .unwrap_or_default()
                            .into_iter()
                            .map(|expr| Item {
                                expr,
                                ..Default::default()
                            })
                            .collect();
                        let mut s = Select {
                            op: tk::SELECT,
                            elist,
                            flags: sf::VALUES,
                            sel_id: self.new_sel_id(),
                            ..Default::default()
                        };
                        if let Some(prev) = chain.take() {
                            s.op = tk::ALL;
                            s.prior = Some(Box::new(prev));
                        }
                        chain = Some(s);
                    }
                    let mut rhs = chain.unwrap_or_default();
                    if rhs.prior.is_some() {
                        rhs.flags |= sf::MULTI_VALUE;
                    }
                    let mut e = Expr::unary(tk::IN_E, lhs);
                    e.select = Some(Box::new(rhs));
                    return Ok(if not { Expr::unary(tk::NOT, e) } else { e });
                }
                let mut e = Expr::unary(tk::IN_E, lhs);
                e.list = Some(v);
                e.propagate_list();
                e
            }
        } else {
            // IN table / IN table-valued-function(...)
            let (name, db) = self.two_part_name()?;
            let mut item = SrcItem {
                name: Some(name),
                db,
                ..Default::default()
            };
            if self.eat(tk::LP) {
                let mut args = Vec::new();
                if self.peek() != tk::RP {
                    loop {
                        args.push(self.expr()?);
                        if !self.eat(tk::COMMA) {
                            break;
                        }
                    }
                }
                self.expect(tk::RP)?;
                item.func_args = Some(args);
            }
            let mut e = Expr::unary(tk::IN_E, lhs);
            e.select = Some(Box::new(Select {
                op: tk::SELECT,
                elist: vec![Item {
                    expr: Expr::new(tk::ASTERISK, ""),
                    ..Default::default()
                }],
                src: vec![item],
                sel_id: self.new_sel_id(),
                ..Default::default()
            }));
            e
        };
        Ok(if not { Expr::unary(tk::NOT, e) } else { e })
    }

    fn unary(&mut self) -> PResult<Expr> {
        let Some(t) = self.tok() else {
            return Err("incomplete input".into());
        };
        let txt = self.text_of(t);
        match t.t {
            tk::NOT => {
                self.i += 1;
                return Ok(Expr::unary(tk::NOT, self.expr_prec(3)?));
            }
            tk::BITNOT => {
                self.i += 1;
                return Ok(Expr::unary(tk::BITNOT, self.expr_prec(12)?));
            }
            tk::PLUS | tk::MINUS => {
                self.i += 1;
                let op = if t.t == tk::PLUS {
                    tk::UPLUS
                } else {
                    tk::UMINUS
                };
                return Ok(Expr::unary(op, self.expr_prec(12)?));
            }
            tk::LP => {
                self.i += 1;
                if matches!(self.peek(), tk::SELECT | tk::WITH | tk::VALUES) {
                    let s = self.select()?;
                    self.expect(tk::RP)?;
                    let mut e = Expr::new(tk::SELECT_E, "");
                    e.select = Some(Box::new(s));
                    return Ok(e);
                }
                let mut v = vec![self.expr()?];
                while self.eat(tk::COMMA) {
                    v.push(self.expr()?);
                }
                self.expect(tk::RP)?;
                if v.len() == 1 {
                    return Ok(v.pop().unwrap_or_default());
                }
                let mut e = Expr::new(tk::VECTOR, "");
                e.list = Some(v);
                e.propagate_list();
                return Ok(e);
            }
            tk::INTEGER => {
                self.i += 1;
                return Ok(int_expr(txt));
            }
            tk::QNUMBER => {
                self.i += 1;
                return dequote_number(txt);
            }
            tk::FLOAT | tk::BLOB | tk::NULL => {
                self.i += 1;
                return Ok(Expr::new(t.t, txt));
            }
            tk::VARIABLE => {
                self.i += 1;
                self.n_var += 1;
                return Ok(Expr::new(tk::VARIABLE, txt));
            }
            tk::STRING if self.peek_at(1) != tk::DOT => {
                self.i += 1;
                return Ok(Expr::new(tk::STRING, dequote(txt)));
            }
            tk::CTIME_KW => {
                self.i += 1;
                let mut f = Expr::new(tk::FUNCTION, txt);
                f.flags |= ep::HAS_FUNC;
                return Ok(f);
            }
            tk::CAST => {
                self.i += 1;
                self.expect(tk::LP)?;
                let e = self.expr()?;
                self.expect(tk::AS)?;
                // typetoken (possibly empty)
                let s = self.pos();
                let mut end = s;
                while Self::is_id(self.peek()) || self.peek() == tk::STRING {
                    end = self.tok().map(|x| x.e).unwrap_or(end);
                    self.i += 1;
                }
                if end > s && self.eat(tk::LP) {
                    self.signed()?;
                    if self.eat(tk::COMMA) {
                        self.signed()?;
                    }
                    end = self.expect(tk::RP)?.e;
                }
                self.expect(tk::RP)?;
                let ty = dequote(self.src.get(s..end).unwrap_or_default());
                let mut c = Expr::unary(tk::CAST_E, e);
                c.token = ty;
                return Ok(c);
            }
            tk::CASE => {
                self.i += 1;
                let base = if self.peek() != tk::WHEN {
                    Some(Box::new(self.expr()?))
                } else {
                    None
                };
                let mut list = Vec::new();
                while self.eat(tk::WHEN) {
                    list.push(self.expr()?);
                    self.expect(tk::THEN)?;
                    list.push(self.expr()?);
                }
                if list.is_empty() {
                    return self.err();
                }
                if self.eat(tk::ELSE) {
                    list.push(self.expr()?);
                }
                self.expect(tk::END)?;
                let mut e = Expr::new(tk::CASE_E, "");
                e.flags = base.as_ref().map(|b| b.flags & ep::PROPAGATE).unwrap_or(0);
                e.left = base;
                e.list = Some(list);
                e.propagate_list();
                return Ok(e);
            }
            tk::EXISTS => {
                self.i += 1;
                self.expect(tk::LP)?;
                let s = self.select()?;
                self.expect(tk::RP)?;
                let mut e = Expr::new(tk::EXISTS_E, "");
                e.select = Some(Box::new(s));
                return Ok(e);
            }
            tk::RAISE => {
                self.i += 1;
                self.expect(tk::LP)?;
                if !self.eat(tk::IGNORE) {
                    match self.peek() {
                        tk::ROLLBACK | tk::ABORT | tk::FAIL => self.i += 1,
                        _ => return self.err(),
                    }
                    self.expect(tk::COMMA)?;
                    self.expr()?;
                }
                self.expect(tk::RP)?;
                return Ok(Expr::new(tk::RAISE_E, ""));
            }
            _ => {}
        }
        let is_name_start = Self::is_id(t.t) || t.t == tk::INDEXED || t.t == tk::JOIN_KW;
        if is_name_start && self.peek_at(1) == tk::LP {
            return self.function_call();
        }
        if is_name_start || t.t == tk::STRING {
            self.i += 1;
            if self.peek() == tk::DOT {
                self.i += 1;
                let b = self.nm()?;
                let left = id_expr(txt);
                let mid = id_expr(self.text_of(b));
                if self.eat(tk::DOT) {
                    let c = self.nm()?;
                    let right = id_expr(self.text_of(c));
                    return Ok(Expr::binary(
                        tk::DOT,
                        left,
                        Expr::binary(tk::DOT, mid, right),
                    ));
                }
                return Ok(Expr::binary(tk::DOT, left, mid));
            }
            return Ok(id_expr(txt));
        }
        self.err()
    }

    fn function_call(&mut self) -> PResult<Expr> {
        let name_tok = self.tok().ok_or_else(|| syntax(""))?;
        self.i += 2;
        let mut f = Expr::new(tk::FUNCTION, dequote(self.text_of(name_tok)));
        f.flags |= ep::HAS_FUNC;
        if self.eat(tk::STAR) {
            // f(*): no argument list
        } else {
            if self.eat(tk::DISTINCT) {
                f.flags |= ep::DISTINCT;
            } else {
                self.eat(tk::ALL);
            }
            let mut args = Vec::new();
            if self.peek() != tk::RP && self.peek() != tk::ORDER {
                loop {
                    args.push(self.expr()?);
                    if !self.eat(tk::COMMA) {
                        break;
                    }
                }
            }
            if args.len() > 1000 {
                return Err(format!("too many arguments on function {}", f.token));
            }
            if self.peek() == tk::ORDER {
                self.i += 1;
                self.expect(tk::BY)?;
                let ob = self.sortlist()?;
                if !args.is_empty() {
                    f.agg_order = Some(ob);
                }
            }
            if !args.is_empty() {
                f.list = Some(args);
                f.propagate_list();
            }
        }
        self.expect(tk::RP)?;
        // filter_over
        let mut win: Option<Window> = None;
        if self.peek() == tk::FILTER {
            self.i += 1;
            self.expect(tk::LP)?;
            self.expect(tk::WHERE)?;
            let fe = self.expr()?;
            self.expect(tk::RP)?;
            win = Some(Window {
                frame_type: tk::FILTER,
                filter: Some(Box::new(fe)),
                ..Default::default()
            });
        }
        if self.eat(tk::OVER) {
            let mut w = if self.eat(tk::LP) {
                let w = self.window()?;
                self.expect(tk::RP)?;
                w
            } else {
                let t = self.nm()?;
                Window {
                    base: Some(self.text_of(t).to_string()),
                    over_name_only: true,
                    ..Default::default()
                }
            };
            if let Some(fw) = win.take() {
                w.filter = fw.filter;
            }
            win = Some(w);
        }
        if let Some(w) = win {
            if f.has(ep::DISTINCT) && w.frame_type != tk::FILTER {
                return Err("DISTINCT is not supported for window functions".into());
            }
            if f.agg_order.is_some() && w.frame_type != tk::FILTER {
                return Err(format!(
                    "ORDER BY may not be used with non-aggregate {}()",
                    f.token
                ));
            }
            f.flags |= ep::WIN_FUNC;
            f.win = Some(Box::new(w));
        }
        Ok(f)
    }
}

/// `sqlite3Expr(TK_STRING, "true"/"false")` + `sqlite3ExprIdToTrueFalse`.
fn truefalse(v: bool) -> Expr {
    let mut e = Expr::new(tk::TRUEFALSE, if v { "true" } else { "false" });
    e.flags |= if v { ep::IS_TRUE } else { ep::IS_FALSE };
    e
}

/// The `sqlite3ExprIsConstant` walk of a single `IN (...)` term: converts unquoted `true` /
/// `false` identifiers it reaches into TK_TRUEFALSE (`sqlite3ExprIdToTrueFalse`) and tells
/// whether the term is constant.
fn constant_walk(e: &mut Expr) -> bool {
    match e.op {
        tk::ID => {
            if e.flags & (ep::QUOTED | ep::INT_VALUE) == 0
                && (e.token.eq_ignore_ascii_case("true") || e.token.eq_ignore_ascii_case("false"))
            {
                let v = e.token.eq_ignore_ascii_case("true");
                e.op = tk::TRUEFALSE;
                e.flags |= if v { ep::IS_TRUE } else { ep::IS_FALSE };
                return true;
            }
            false
        }
        tk::DOT | tk::RAISE_E | tk::SELECT_E | tk::EXISTS_E => false,
        tk::IN_E if e.select.is_some() => false,
        tk::FUNCTION => {
            if e.has(ep::WIN_FUNC) {
                return false;
            }
            for a in e.list.iter_mut().flatten() {
                if !constant_walk(a) {
                    return false;
                }
            }
            let n = i32::try_from(e.list.as_ref().map(Vec::len).unwrap_or(0)).unwrap_or(i32::MAX);
            crate::functions::find(&e.token, n).is_some_and(|d| !d.is_agg && d.flags & 0x800 != 0)
        }
        _ => {
            for x in [e.left.as_deref_mut(), e.right.as_deref_mut()]
                .into_iter()
                .flatten()
            {
                if !constant_walk(x) {
                    return false;
                }
            }
            for x in e.list.iter_mut().flatten() {
                if !constant_walk(x) {
                    return false;
                }
            }
            true
        }
    }
}

/// `sqlite3ExprAnd` as the parser applies it to `expr AND expr`.
fn expr_and(l: Expr, r: Expr) -> Expr {
    let f = l.flags | r.flags;
    if f & (ep::OUTER_ON | ep::INNER_ON | ep::IS_FALSE | ep::HAS_FUNC) == ep::IS_FALSE {
        return int_expr("0");
    }
    Expr::binary(tk::AND, l, r)
}

/// `tokenExpr(TK_ID, token)`: dequoted, with EP_DblQuoted for "...".
fn id_expr(text: &str) -> Expr {
    let mut e = Expr::new(tk::ID, dequote(text));
    if text.starts_with('"') {
        e.flags |= ep::DBL_QUOTED;
    }
    if text
        .as_bytes()
        .first()
        .copied()
        .is_some_and(crate::token::is_quote)
    {
        e.flags |= ep::QUOTED;
    }
    e
}

/// `sqlite3DequoteNumber`.
fn dequote_number(text: &str) -> PResult<Expr> {
    let b = text.as_bytes();
    let hex = b.first() == Some(&b'0') && matches!(b.get(1), Some(b'x' | b'X'));
    let mut op = tk::INTEGER;
    let mut out = String::new();
    for (k, &c) in b.iter().enumerate() {
        if c != b'_' {
            out.push(c as char);
            if matches!(c, b'e' | b'E' | b'.') {
                op = tk::FLOAT;
            }
        } else {
            let prev = k
                .checked_sub(1)
                .and_then(|p| b.get(p))
                .copied()
                .unwrap_or(0);
            let next = b.get(k + 1).copied().unwrap_or(0);
            let ok = if hex {
                prev.is_ascii_hexdigit() && next.is_ascii_hexdigit()
            } else {
                prev.is_ascii_digit() && next.is_ascii_digit()
            };
            if !ok {
                return Err(format!("unrecognized token: \"{text}\""));
            }
        }
    }
    if hex {
        op = tk::INTEGER;
    }
    if op == tk::INTEGER {
        return Ok(int_expr(&out));
    }
    Ok(Expr::new(op, out))
}

/// `sqlite3JoinType`.
fn join_type(names: &[&str]) -> PResult<u8> {
    let mut t = 0u8;
    for n in names {
        let code = match n.to_ascii_lowercase().as_str() {
            "natural" => jt::NATURAL,
            "left" => jt::LEFT | jt::OUTER,
            "outer" => jt::OUTER,
            "right" => jt::RIGHT | jt::OUTER,
            "full" => jt::LEFT | jt::RIGHT | jt::OUTER,
            "inner" => jt::INNER,
            "cross" => jt::INNER | jt::CROSS,
            _ => jt::ERROR,
        };
        t |= code;
        if code == jt::ERROR {
            break;
        }
    }
    if t & (jt::INNER | jt::OUTER) == (jt::INNER | jt::OUTER)
        || t & jt::ERROR != 0
        || t & (jt::OUTER | jt::LEFT | jt::RIGHT) == jt::OUTER
    {
        return Err(format!("unknown join type: {}", names.join(" ")));
    }
    Ok(t)
}

/// Tokenize the whole text (trigger bodies contain `;`).
/// The tokens of `src` as `sqlite3RunParser` produces them (statement after statement). An
/// illegal token ends the list (as `TK_ILLEGAL`): SQLite reports it only when the parser
/// reaches it.
fn tokenize_all(src: &str) -> PResult<Vec<Tok>> {
    let z = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut last = 0u8;
    while i < z.len() {
        let (t, n) = crate::token::next_token(z.get(i..).unwrap_or_default(), last);
        if n == 0 {
            break;
        }
        match t {
            tk::SPACE | tk::COMMENT => {}
            tk::ILLEGAL => {
                out.push(Tok { t, s: i, e: i + n });
                break;
            }
            _ => {
                out.push(Tok { t, s: i, e: i + n });
                last = t;
            }
        }
        i += n;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stmt(sql: &str) -> PResult<Stmt> {
        Parser::new(sql)?.parse_schema_stmt()
    }

    #[test]
    fn create_table_actions() {
        let Ok(Stmt::Table(t)) = stmt(
            "CREATE TABLE \"t\" (a INTEGER PRIMARY KEY AUTOINCREMENT, b varchar (10) NOT NULL DEFAULT - 1, c GENERATED ALWAYS AS (a) STORED, UNIQUE (b, c) ON CONFLICT REPLACE, FOREIGN KEY (b) REFERENCES p (x) ON DELETE CASCADE) WITHOUT ROWID, STRICT",
        ) else {
            unreachable!("parse failed")
        };
        assert_eq!(t.name, "t");
        assert!(t.without_rowid && t.strict);
        let kinds: Vec<String> = t.actions.iter().map(|a| format!("{a:?}")).collect();
        assert!(kinds.iter().any(|k| k.contains("varchar (10)")));
        assert!(kinds.iter().any(|k| k.contains("Default(\"- 1\", true)")));
        assert!(
            kinds
                .iter()
                .any(|k| k.contains("Some(\"INT GENERATED ALWAYS\")")
                    || k.contains("Generated(Some(\"STORED\"))"))
        );
    }

    #[test]
    fn rejects_trailing_text() {
        assert!(stmt("CREATE TABLE t(a)").is_ok());
        assert!(stmt("CREATE TABLE t(a);").is_ok());
        assert!(stmt("CREATE TABLE t(a); ").is_err());
        assert!(stmt("CREATE TABLE t(a) x y").is_err());
        assert!(stmt("CREATE TABLE t(a) STRICT").is_ok());
        assert!(stmt("CREATE TABLE t(a) WITHOUT x").is_err());
    }

    #[test]
    fn views_and_triggers() {
        assert!(stmt("CREATE VIEW v AS SELECT a, count(*) OVER (PARTITION BY b ORDER BY c ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM t WHERE a LIKE 'x%' ESCAPE '\\' GROUP BY 1 HAVING 1 ORDER BY 2 LIMIT 3").is_ok());
        assert!(stmt("CREATE VIEW v AS SELECT a FROM t ORDER BY a UNION SELECT b FROM u").is_err());
        assert!(stmt("CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW WHEN new.a > 0 BEGIN UPDATE u SET x = new.a WHERE id = 1; INSERT INTO log (a) VALUES (new.a); DELETE FROM z; SELECT 1; END").is_ok());
        assert!(
            stmt("CREATE TRIGGER tr AFTER INSERT ON t BEGIN UPDATE main.u SET x = 1; END").is_err()
        );
        assert!(stmt("CREATE VIEW v AS SELECT ?").is_err());
    }
}
