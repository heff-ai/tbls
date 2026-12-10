//! AST (port of `expr/ast`), node printing (`ast/print.go`) and `ast.Walk`.

use crate::nature::Nature;
use crate::value::V;

#[derive(Clone, Debug)]
pub struct Node {
    /// `Location.From` (rune offset).
    pub loc: usize,
    pub kind: NodeKind,
    pub nat: Nature,
}

#[derive(Clone, Debug)]
pub enum NodeKind {
    Nil,
    Ident(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(Vec<u8>),
    Bytes(Vec<u8>),
    Const(V),
    Unary {
        op: String,
        node: Box<Node>,
    },
    Binary {
        op: String,
        left: Box<Node>,
        right: Box<Node>,
    },
    Chain(Box<Node>),
    Member {
        node: Box<Node>,
        prop: Box<Node>,
        optional: bool,
        method: bool,
    },
    Slice {
        node: Box<Node>,
        from: Option<Box<Node>>,
        to: Option<Box<Node>>,
    },
    Call {
        callee: Box<Node>,
        args: Vec<Node>,
    },
    Builtin {
        name: String,
        args: Vec<Node>,
        throws: bool,
        map: Option<Box<Node>>,
        threshold: Option<i64>,
    },
    Predicate(Box<Node>),
    Pointer(String),
    VarDecl {
        name: String,
        value: Box<Node>,
        expr: Box<Node>,
    },
    Seq(Vec<Node>),
    Cond {
        ternary: bool,
        cond: Box<Node>,
        e1: Box<Node>,
        e2: Box<Node>,
    },
    Array(Vec<Node>),
    Map(Vec<Node>),
    Pair {
        key: Box<Node>,
        value: Box<Node>,
    },
}

impl Node {
    pub fn new(kind: NodeKind, loc: usize) -> Node {
        Node {
            loc,
            kind,
            nat: Nature::unknown(),
        }
    }

    pub fn builtin(name: &str, args: Vec<Node>) -> NodeKind {
        NodeKind::Builtin {
            name: name.to_string(),
            args,
            throws: false,
            map: None,
            threshold: None,
        }
    }
}

/// Post-order walk (`ast.Walk`); `BuiltinNode.Map` is not visited.
pub fn walk(node: &mut Node, f: &mut dyn FnMut(&mut Node)) {
    match &mut node.kind {
        NodeKind::Nil
        | NodeKind::Ident(_)
        | NodeKind::Int(_)
        | NodeKind::Float(_)
        | NodeKind::Bool(_)
        | NodeKind::Str(_)
        | NodeKind::Bytes(_)
        | NodeKind::Const(_)
        | NodeKind::Pointer(_) => {}
        NodeKind::Unary { node, .. } => walk(node, f),
        NodeKind::Binary { left, right, .. } => {
            walk(left, f);
            walk(right, f);
        }
        NodeKind::Chain(n) | NodeKind::Predicate(n) => walk(n, f),
        NodeKind::Member { node, prop, .. } => {
            walk(node, f);
            walk(prop, f);
        }
        NodeKind::Slice { node, from, to } => {
            walk(node, f);
            if let Some(n) = from {
                walk(n, f);
            }
            if let Some(n) = to {
                walk(n, f);
            }
        }
        NodeKind::Call { callee, args } => {
            walk(callee, f);
            for a in args {
                walk(a, f);
            }
        }
        NodeKind::Builtin { args, .. } => {
            for a in args {
                walk(a, f);
            }
        }
        NodeKind::VarDecl { value, expr, .. } => {
            walk(value, f);
            walk(expr, f);
        }
        NodeKind::Seq(v) | NodeKind::Array(v) | NodeKind::Map(v) => {
            for a in v {
                walk(a, f);
            }
        }
        NodeKind::Cond { cond, e1, e2, .. } => {
            walk(cond, f);
            walk(e1, f);
            walk(e2, f);
        }
        NodeKind::Pair { key, value } => {
            walk(key, f);
            walk(value, f);
        }
    }
    f(node);
}

/// `ast.Find`: first node (pre-order? Go's Find walks post-order) matching.
pub fn find(node: &Node, pred: &dyn Fn(&Node) -> bool) -> bool {
    let mut found = false;
    let mut n = node.clone();
    walk(&mut n, &mut |x: &mut Node| {
        if !found && pred(x) {
            found = true;
        }
    });
    found
}

fn unary_prec(op: &str) -> i32 {
    match op {
        "not" | "!" => 50,
        _ => 90,
    }
}

fn binary_prec(op: &str) -> (i32, bool) {
    match op {
        "|" => (0, false),
        "or" | "||" => (10, false),
        "and" | "&&" => (15, false),
        "==" | "!=" | "<" | ">" | ">=" | "<=" | "in" | "matches" | "contains" | "startsWith"
        | "endsWith" => (20, false),
        ".." => (25, false),
        "+" | "-" => (30, false),
        "*" | "/" | "%" => (60, false),
        "**" | "^" => (100, true),
        "??" => (500, false),
        // Go's map lookup of an unknown operator yields the zero Operator.
        _ => (0, false),
    }
}

fn is_boolean(op: &str) -> bool {
    matches!(op, "and" | "or" | "&&" | "||")
}

/// Node printing failed (Go would panic in `json.Marshal` of a constant).
#[derive(Debug)]
pub struct PrintPanic(pub String);

/// `Node.String()`.
pub fn print(n: &Node) -> Result<Vec<u8>, PrintPanic> {
    let mut out = Vec::new();
    print_into(&mut out, n)?;
    Ok(out)
}

fn s(out: &mut Vec<u8>, x: &str) {
    out.extend_from_slice(x.as_bytes());
}

fn wrapped(out: &mut Vec<u8>, n: &Node, wrap: bool) -> Result<(), PrintPanic> {
    if wrap {
        out.push(b'(');
        print_into(out, n)?;
        out.push(b')');
        Ok(())
    } else {
        print_into(out, n)
    }
}

fn print_into(out: &mut Vec<u8>, n: &Node) -> Result<(), PrintPanic> {
    match &n.kind {
        NodeKind::Nil => s(out, "nil"),
        NodeKind::Ident(v) => s(out, v),
        NodeKind::Int(i) => s(out, &i.to_string()),
        NodeKind::Float(f) => s(out, &crate::gofmt::format_float(*f)),
        NodeKind::Bool(b) => s(out, if *b { "true" } else { "false" }),
        NodeKind::Str(v) => s(out, &crate::gofmt::quote_bytes(v)),
        NodeKind::Bytes(v) => {
            out.push(b'b');
            s(out, &crate::gofmt::quote_bytes(v));
        }
        NodeKind::Const(v) => {
            if matches!(v, V::Nil) {
                s(out, "nil");
            } else {
                match crate::gojson::marshal(v, false) {
                    Ok(b) => out.extend_from_slice(&b),
                    Err(e) => return Err(PrintPanic(e)),
                }
            }
        }
        NodeKind::Unary { op, node } => {
            let opv = if op == "not" { "not " } else { op.as_str() };
            let wrap = match &node.kind {
                NodeKind::Binary { op: bop, .. } => binary_prec(bop).0 < unary_prec(op),
                NodeKind::Cond { .. } => true,
                _ => false,
            };
            s(out, opv);
            wrapped(out, node, wrap)?;
        }
        NodeKind::Binary { op, left, right } => {
            if op == ".." {
                print_into(out, left)?;
                s(out, "..");
                print_into(out, right)?;
                return Ok(());
            }
            let (prec, right_assoc) = binary_prec(op);
            let mut lwrap = false;
            let mut rwrap = false;
            if let NodeKind::Unary { op: uop, .. } = &left.kind
                && unary_prec(uop) < prec
            {
                lwrap = true;
            }
            if let NodeKind::Binary { op: lop, .. } = &left.kind {
                let lp = binary_prec(lop).0;
                if lp < prec {
                    lwrap = true;
                }
                if lp == prec && right_assoc {
                    lwrap = true;
                }
                if lop == "??" {
                    lwrap = true;
                }
                if is_boolean(lop) && op != lop {
                    lwrap = true;
                }
            }
            if let NodeKind::Binary { op: rop, .. } = &right.kind {
                let rp = binary_prec(rop).0;
                if rp < prec {
                    rwrap = true;
                }
                if rp == prec && !right_assoc {
                    rwrap = true;
                }
                if is_boolean(rop) && op != rop {
                    rwrap = true;
                }
            }
            if matches!(left.kind, NodeKind::Cond { .. }) {
                lwrap = true;
            }
            if matches!(right.kind, NodeKind::Cond { .. }) {
                rwrap = true;
            }
            wrapped(out, left, lwrap)?;
            out.push(b' ');
            s(out, op);
            out.push(b' ');
            wrapped(out, right, rwrap)?;
        }
        NodeKind::Chain(inner) | NodeKind::Predicate(inner) => print_into(out, inner)?,
        NodeKind::Member {
            node,
            prop,
            optional,
            ..
        } => {
            let mut base = Vec::new();
            print_into(&mut base, node)?;
            if matches!(node.kind, NodeKind::Binary { .. }) {
                let mut w = vec![b'('];
                w.extend_from_slice(&base);
                w.push(b')');
                base = w;
            }
            let ident = match &prop.kind {
                NodeKind::Str(v) => std::str::from_utf8(v)
                    .ok()
                    .filter(|x| crate::parser::is_valid_identifier(x)),
                _ => None,
            };
            if *optional {
                out.extend_from_slice(&base);
                if let Some(id) = ident {
                    s(out, "?.");
                    s(out, id);
                } else {
                    s(out, "?.[");
                    print_into(out, prop)?;
                    out.push(b']');
                }
                return Ok(());
            }
            if let Some(id) = ident {
                if matches!(node.kind, NodeKind::Pointer(_)) {
                    out.push(b'.');
                    s(out, id);
                    return Ok(());
                }
                out.extend_from_slice(&base);
                out.push(b'.');
                s(out, id);
                return Ok(());
            }
            out.extend_from_slice(&base);
            out.push(b'[');
            print_into(out, prop)?;
            out.push(b']');
        }
        NodeKind::Slice { node, from, to } => {
            print_into(out, node)?;
            out.push(b'[');
            if let Some(f) = from {
                print_into(out, f)?;
            }
            out.push(b':');
            if let Some(t) = to {
                print_into(out, t)?;
            }
            out.push(b']');
        }
        NodeKind::Call { callee, args } => {
            print_into(out, callee)?;
            print_args(out, args)?;
        }
        NodeKind::Builtin { name, args, .. } => {
            s(out, name);
            print_args(out, args)?;
        }
        NodeKind::Pointer(name) => {
            out.push(b'#');
            s(out, name);
        }
        NodeKind::VarDecl { name, value, expr } => {
            s(out, "let ");
            s(out, name);
            s(out, " = ");
            print_into(out, value)?;
            s(out, "; ");
            print_into(out, expr)?;
        }
        NodeKind::Seq(nodes) => {
            for (i, x) in nodes.iter().enumerate() {
                if i > 0 {
                    s(out, "; ");
                }
                print_into(out, x)?;
            }
        }
        NodeKind::Cond {
            ternary,
            cond,
            e1,
            e2,
        } => {
            if !*ternary {
                s(out, "if ");
                print_into(out, cond)?;
                s(out, " { ");
                print_into(out, e1)?;
                if let NodeKind::Cond { ternary: false, .. } = &e2.kind {
                    s(out, " } else ");
                    print_into(out, e2)?;
                } else {
                    s(out, " } else { ");
                    print_into(out, e2)?;
                    s(out, " }");
                }
                return Ok(());
            }
            let is_cond = |n: &Node| matches!(n.kind, NodeKind::Cond { .. });
            wrapped(out, cond, is_cond(cond))?;
            s(out, " ? ");
            wrapped(out, e1, is_cond(e1))?;
            s(out, " : ");
            wrapped(out, e2, is_cond(e2))?;
        }
        NodeKind::Array(nodes) => {
            out.push(b'[');
            for (i, x) in nodes.iter().enumerate() {
                if i > 0 {
                    s(out, ", ");
                }
                print_into(out, x)?;
            }
            out.push(b']');
        }
        NodeKind::Map(pairs) => {
            out.push(b'{');
            for (i, x) in pairs.iter().enumerate() {
                if i > 0 {
                    s(out, ", ");
                }
                print_into(out, x)?;
            }
            out.push(b'}');
        }
        NodeKind::Pair { key, value } => {
            if let NodeKind::Str(k) = &key.kind {
                match std::str::from_utf8(k)
                    .ok()
                    .filter(|x| crate::parser::is_valid_identifier(x))
                {
                    Some(id) => s(out, id),
                    None => print_into(out, key)?,
                }
            } else {
                out.push(b'(');
                print_into(out, key)?;
                out.push(b')');
            }
            s(out, ": ");
            print_into(out, value)?;
        }
    }
    Ok(())
}

fn print_args(out: &mut Vec<u8>, args: &[Node]) -> Result<(), PrintPanic> {
    out.push(b'(');
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            s(out, ", ");
        }
        print_into(out, a)?;
    }
    out.push(b')');
    Ok(())
}
