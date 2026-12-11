//! Port of `expr/optimizer`: `inArray`, `fold`, `inRange`, `filterMap`,
//! `filterLen`, `filterLast`, `filterFirst`, `predicateCombination`,
//! `sumRange`, `sumArray`, `sumMap`, `countAny` and `countThreshold`.

use crate::ast::{Node, NodeKind, find, print, walk};
use crate::nature::Nature;
use crate::parser::{LocError, Unsup};
use crate::types::{Kind, Type};
use crate::value::{Fail, MapV, V};
use std::collections::BTreeSet;
use std::sync::Arc;

pub fn optimize(tree: &mut Node) -> Result<Result<(), LocError>, Unsup> {
    walk(tree, &mut in_array);
    for _ in 0..=1000 {
        let mut applied = false;
        let mut err: Option<LocError> = None;
        let mut unsup: Option<String> = None;
        walk(tree, &mut |n: &mut Node| match fold(n) {
            Ok(true) => applied = true,
            Ok(false) => {}
            Err(FoldErr::Loc(e)) => err = Some(e),
            Err(FoldErr::Unsup(u)) => {
                if unsup.is_none() {
                    unsup = Some(u)
                }
            }
        });
        if let Some(u) = unsup {
            return Err(Unsup(u));
        }
        if let Some(e) = err {
            return Ok(Err(e));
        }
        if !applied {
            break;
        }
    }
    walk(tree, &mut in_range);
    walk(tree, &mut filter_map);
    walk(tree, &mut filter_len);
    walk(tree, &mut filter_last);
    walk(tree, &mut filter_first);
    let mut panicked: Option<String> = None;
    walk(tree, &mut |n: &mut Node| {
        if panicked.is_none()
            && let Err(e) = predicate_combination(n)
        {
            panicked = Some(e);
        }
    });
    if let Some(p) = panicked {
        return Err(Unsup(format!("internal: {p}")));
    }
    walk(tree, &mut sum_range);
    walk(tree, &mut sum_array);
    walk(tree, &mut sum_map);
    walk(tree, &mut count_any);
    walk(tree, &mut count_threshold);
    Ok(Ok(()))
}

fn nil_node() -> Node {
    Node::new(NodeKind::Nil, 0)
}

fn take(b: &mut Box<Node>) -> Node {
    std::mem::replace(&mut **b, nil_node())
}

/// `patchWithType`: replace, keep the location, type from the literal.
fn patch(node: &mut Node, kind: NodeKind) {
    let nat = match &kind {
        NodeKind::Bool(_) => Nature::of(Type::Bool),
        NodeKind::Int(_) => Nature::of(Type::Int),
        NodeKind::Float(_) => Nature::of(Type::Float64),
        NodeKind::Str(_) => Nature::of(Type::String),
        NodeKind::Const(v) => Nature::of_opt(v.type_of()),
        _ => Nature::unknown(),
    };
    node.kind = kind;
    node.nat = nat;
}

/// `patchCopyType`: replace, keep the location and the old node's type.
fn patch_copy(node: &mut Node, kind: NodeKind) {
    let nat = node.nat.retyped();
    node.kind = kind;
    node.nat = nat;
}

fn in_array(node: &mut Node) {
    let NodeKind::Binary { op, left, right } = &mut node.kind else {
        return;
    };
    if op != "in" {
        return;
    }
    let NodeKind::Array(items) = &right.kind else {
        return;
    };
    if items.is_empty() {
        return;
    }
    let mut constant: Option<V> = None;
    if left.nat.node_type().kind() == Kind::Int
        && items.iter().all(|a| matches!(a.kind, NodeKind::Int(_)))
    {
        let set: BTreeSet<i64> = items
            .iter()
            .filter_map(|a| match a.kind {
                NodeKind::Int(i) => Some(i),
                _ => None,
            })
            .collect();
        constant = Some(V::Map(Arc::new(MapV::IntSet(set))));
    } else if items.iter().all(|a| matches!(a.kind, NodeKind::Str(_))) {
        let set: BTreeSet<Vec<u8>> = items
            .iter()
            .filter_map(|a| match &a.kind {
                NodeKind::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
        constant = Some(V::Map(Arc::new(MapV::StrSet(set))));
    }
    let Some(v) = constant else {
        return;
    };
    let mut c = Node::new(NodeKind::Const(v.clone()), 0);
    c.nat = Nature::of_opt(v.type_of());
    let new_left = take(left);
    patch_copy(
        node,
        NodeKind::Binary {
            op: "in".into(),
            left: Box::new(new_left),
            right: Box::new(c),
        },
    );
}

fn in_range(node: &mut Node) {
    let NodeKind::Binary { op, left, right } = &node.kind else {
        return;
    };
    if op != "in" || left.nat.node_type().kind() != Kind::Int {
        return;
    }
    let NodeKind::Binary {
        op: rop,
        left: from,
        right: to,
    } = &right.kind
    else {
        return;
    };
    if rop != ".." {
        return;
    }
    let (NodeKind::Int(_), NodeKind::Int(_)) = (&from.kind, &to.kind) else {
        return;
    };
    let ge = Node::new(
        NodeKind::Binary {
            op: ">=".into(),
            left: left.clone(),
            right: from.clone(),
        },
        0,
    );
    let le = Node::new(
        NodeKind::Binary {
            op: "<=".into(),
            left: left.clone(),
            right: to.clone(),
        },
        0,
    );
    patch_copy(
        node,
        NodeKind::Binary {
            op: "and".into(),
            left: Box::new(ge),
            right: Box::new(le),
        },
    );
}

enum FoldErr {
    Loc(LocError),
    Unsup(String),
}

#[derive(Clone, Copy)]
enum Lit {
    I(i64),
    F(f64),
}

fn num(n: &Node) -> Option<Lit> {
    match n.kind {
        NodeKind::Int(i) => Some(Lit::I(i)),
        NodeKind::Float(f) => Some(Lit::F(f)),
        _ => None,
    }
}

fn boolv(n: &Node) -> Option<bool> {
    match n.kind {
        NodeKind::Bool(b) => Some(b),
        _ => None,
    }
}

fn lf(l: Lit) -> f64 {
    match l {
        Lit::I(i) => i as f64,
        Lit::F(f) => f,
    }
}

fn fold(node: &mut Node) -> Result<bool, FoldErr> {
    let loc = node.loc;
    match &mut node.kind {
        NodeKind::Unary { op, node: inner } => {
            let new = match (op.as_str(), &inner.kind) {
                ("-", NodeKind::Int(i)) => Some(NodeKind::Int(i.wrapping_neg())),
                ("-", NodeKind::Float(f)) => Some(NodeKind::Float(-*f)),
                ("+", NodeKind::Int(i)) => Some(NodeKind::Int(*i)),
                ("+", NodeKind::Float(f)) => Some(NodeKind::Float(*f)),
                ("!" | "not", NodeKind::Bool(b)) => Some(NodeKind::Bool(!*b)),
                _ => None,
            };
            if let Some(k) = new {
                patch(node, k);
                return Ok(true);
            }
        }
        NodeKind::Binary { op, left, right } => {
            let op = op.clone();
            match op.as_str() {
                "+" | "-" | "*" | "/" | "**" | "^" => {
                    if let (Some(a), Some(b)) = (num(left), num(right)) {
                        let k = match (op.as_str(), a, b) {
                            ("+", Lit::I(x), Lit::I(y)) => NodeKind::Int(x.wrapping_add(y)),
                            ("-", Lit::I(x), Lit::I(y)) => NodeKind::Int(x.wrapping_sub(y)),
                            ("*", Lit::I(x), Lit::I(y)) => NodeKind::Int(x.wrapping_mul(y)),
                            _ => {
                                let (x, y) = (lf(a), lf(b));
                                NodeKind::Float(match op.as_str() {
                                    "+" => x + y,
                                    "-" => x - y,
                                    "*" => x * y,
                                    "/" => x / y,
                                    _ => match crate::gomath::pow(x, y) {
                                        Ok(v) => v,
                                        Err(Fail::Unsup(u)) | Err(Fail::Panic(u)) => {
                                            return Err(FoldErr::Unsup(u));
                                        }
                                    },
                                })
                            }
                        };
                        patch(node, k);
                        return Ok(true);
                    }
                    if op == "+"
                        && let (NodeKind::Str(a), NodeKind::Str(b)) = (&left.kind, &right.kind)
                    {
                        let mut s = a.clone();
                        s.extend_from_slice(b);
                        patch(node, NodeKind::Str(s));
                        return Ok(true);
                    }
                }
                "%" => {
                    if let (NodeKind::Int(a), NodeKind::Int(b)) = (&left.kind, &right.kind) {
                        if *b == 0 {
                            return Err(FoldErr::Loc(LocError {
                                from: loc,
                                message: "integer divide by zero".into(),
                            }));
                        }
                        let v = a.wrapping_rem(*b);
                        patch(node, NodeKind::Int(v));
                        return Ok(true);
                    }
                }
                "and" | "&&" => {
                    let a = boolv(left);
                    let b = boolv(right);
                    if a == Some(true) {
                        let r = take(right).kind;
                        patch_copy(node, r);
                        return Ok(true);
                    } else if b == Some(true) {
                        let l = take(left).kind;
                        patch_copy(node, l);
                        return Ok(true);
                    } else if a == Some(false) || b == Some(false) {
                        patch(node, NodeKind::Bool(false));
                        return Ok(true);
                    }
                }
                "or" | "||" => {
                    let a = boolv(left);
                    let b = boolv(right);
                    if a == Some(false) {
                        let r = take(right).kind;
                        patch_copy(node, r);
                        return Ok(true);
                    } else if b == Some(false) {
                        let l = take(left).kind;
                        patch_copy(node, l);
                        return Ok(true);
                    } else if a == Some(true) || b == Some(true) {
                        patch(node, NodeKind::Bool(true));
                        return Ok(true);
                    }
                }
                "==" => {
                    let r = match (&left.kind, &right.kind) {
                        (NodeKind::Int(a), NodeKind::Int(b)) => Some(a == b),
                        (NodeKind::Str(a), NodeKind::Str(b)) => Some(a == b),
                        (NodeKind::Bool(a), NodeKind::Bool(b)) => Some(a == b),
                        _ => None,
                    };
                    if let Some(v) = r {
                        patch(node, NodeKind::Bool(v));
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        NodeKind::Array(items) if !items.is_empty() => {
            let mut vals = Vec::with_capacity(items.len());
            for a in items.iter() {
                match &a.kind {
                    NodeKind::Int(i) => vals.push(V::Int(*i)),
                    NodeKind::Float(f) => vals.push(V::Float(*f)),
                    NodeKind::Str(s) => vals.push(V::b(s)),
                    NodeKind::Bool(b) => vals.push(V::Bool(*b)),
                    _ => return Ok(false),
                }
            }
            patch(node, NodeKind::Const(V::any_slice(vals)));
            return Ok(true);
        }
        NodeKind::Builtin { name, args, .. } if name == "filter" && args.len() == 2 => {
            if let NodeKind::Builtin {
                name: bname,
                args: bargs,
                ..
            } = &args[0].kind
                && bname == "filter"
            {
                let (Some(NodeKind::Predicate(p1)), NodeKind::Predicate(p2)) =
                    (bargs.get(1).map(|n| &n.kind), &args[1].kind)
                else {
                    // The parser always wraps a filter's second argument in a predicate.
                    return Err(FoldErr::Unsup(
                        "internal: filter argument is not a predicate".into(),
                    ));
                };
                let and = Node::new(
                    NodeKind::Binary {
                        op: "&&".into(),
                        left: p1.clone(),
                        right: p2.clone(),
                    },
                    0,
                );
                let pred = Node::new(NodeKind::Predicate(Box::new(and)), 0);
                let base = bargs[0].clone();
                patch_copy(node, Node::builtin("filter", vec![base, pred]));
                return Ok(true);
            }
        }
        _ => {}
    }
    Ok(false)
}

fn is_index_pointer(n: &Node) -> bool {
    matches!(&n.kind, NodeKind::Pointer(p) if p == "index")
}

fn filter_map(node: &mut Node) {
    let NodeKind::Builtin { name, args, .. } = &node.kind else {
        return;
    };
    if name != "map" || args.len() != 2 || find(&args[1], &is_index_pointer) {
        return;
    }
    let NodeKind::Predicate(pbody) = &args[1].kind else {
        return;
    };
    let NodeKind::Builtin {
        name: fname,
        args: fargs,
        map: None,
        ..
    } = &args[0].kind
    else {
        return;
    };
    if fname != "filter" {
        return;
    }
    let kind = NodeKind::Builtin {
        name: "filter".into(),
        args: fargs.clone(),
        throws: false,
        map: Some(pbody.clone()),
        threshold: None,
    };
    patch_copy(node, kind);
}

fn filter_len(node: &mut Node) {
    let NodeKind::Builtin { name, args, .. } = &node.kind else {
        return;
    };
    if name != "len" || args.len() != 1 {
        return;
    }
    let NodeKind::Builtin {
        name: fname,
        args: fargs,
        ..
    } = &args[0].kind
    else {
        return;
    };
    if fname != "filter" || fargs.len() != 2 {
        return;
    }
    let k = Node::builtin("count", fargs.clone());
    patch_copy(node, k);
}

fn filter_first_last(node: &mut Node, index: i64, member_name: &str, fn_name: &str) {
    let mut new: Option<NodeKind> = None;
    if let NodeKind::Member {
        node: base,
        prop,
        optional: false,
        ..
    } = &node.kind
        && let NodeKind::Int(i) = prop.kind
        && i == index
        && let NodeKind::Builtin {
            name: fname,
            args: fargs,
            map,
            ..
        } = &base.kind
        && fname == "filter"
        && fargs.len() == 2
    {
        new = Some(NodeKind::Builtin {
            name: member_name.into(),
            args: fargs.clone(),
            throws: true,
            map: map.clone(),
            threshold: None,
        });
    }
    if let Some(k) = new {
        patch_copy(node, k);
    }
    let mut new: Option<NodeKind> = None;
    if let NodeKind::Builtin { name, args, .. } = &node.kind
        && name == fn_name
        && args.len() == 1
        && let NodeKind::Builtin {
            name: fname,
            args: fargs,
            map,
            ..
        } = &args[0].kind
        && fname == "filter"
        && fargs.len() == 2
    {
        new = Some(NodeKind::Builtin {
            name: member_name.into(),
            args: fargs.clone(),
            throws: false,
            map: map.clone(),
            threshold: None,
        });
    }
    if let Some(k) = new {
        patch_copy(node, k);
    }
}

fn filter_last(node: &mut Node) {
    filter_first_last(node, -1, "findLast", "last");
}

fn filter_first(node: &mut Node) {
    filter_first_last(node, 0, "find", "first");
}

fn combined_operator(f: &str, op: &str) -> Option<&'static str> {
    match (f, op) {
        ("all", "and") => Some("and"),
        ("all", "&&") => Some("&&"),
        ("any", "or") => Some("or"),
        ("any", "||") => Some("||"),
        ("none", "and") => Some("or"),
        ("none", "&&") => Some("||"),
        _ => None,
    }
}

fn predicate_combination(node: &mut Node) -> Result<(), String> {
    let mut new: Option<NodeKind> = None;
    if let NodeKind::Binary { op, left, right } = &node.kind
        && matches!(op.as_str(), "and" | "or" | "&&" | "||")
        && let NodeKind::Builtin {
            name: lname,
            args: largs,
            ..
        } = &left.kind
        && let Some(cop) = combined_operator(lname, op)
        && let NodeKind::Builtin {
            name: rname,
            args: rargs,
            ..
        } = &right.kind
        && rname == lname
    {
        let (Some(l0), Some(r0)) = (largs.first(), rargs.first()) else {
            return Ok(());
        };
        if l0.nat.node_type() == r0.nat.node_type() {
            let ls = print(l0).map_err(|e| e.0)?;
            let rs = print(r0).map_err(|e| e.0)?;
            if ls == rs {
                let (Some(NodeKind::Predicate(lp)), Some(NodeKind::Predicate(rp))) =
                    (largs.get(1).map(|n| &n.kind), rargs.get(1).map(|n| &n.kind))
                else {
                    return Err("predicate argument is not a predicate".into());
                };
                let mut body = Node::new(
                    NodeKind::Binary {
                        op: cop.into(),
                        left: lp.clone(),
                        right: rp.clone(),
                    },
                    0,
                );
                predicate_combination(&mut body)?;
                let pred = Node::new(NodeKind::Predicate(Box::new(body)), 0);
                new = Some(Node::builtin(lname, vec![l0.clone(), pred]));
            }
        }
    }
    if let Some(k) = new {
        patch_copy(node, k);
    }
    Ok(())
}

fn sum_range(node: &mut Node) {
    let mut result: Option<i64> = None;
    if let NodeKind::Builtin { name, args, .. } = &node.kind {
        if name == "sum"
            && (args.len() == 1 || args.len() == 2)
            && let NodeKind::Binary { op, left, right } = &args[0].kind
            && op == ".."
            && let (NodeKind::Int(m), NodeKind::Int(n)) = (&left.kind, &right.kind)
            && n >= m
        {
            let (m, n) = (*m, *n);
            let count = n.wrapping_sub(m).wrapping_add(1);
            let sum = count.wrapping_mul(m.wrapping_add(n)) / 2;
            if args.len() == 1 {
                result = Some(sum);
            } else {
                result = apply_sum_predicate(sum, count, &args[1]);
            }
        }
        if name == "reduce"
            && (args.len() == 2 || args.len() == 3)
            && let NodeKind::Binary { op, left, right } = &args[0].kind
            && op == ".."
            && let (NodeKind::Int(m), NodeKind::Int(n)) = (&left.kind, &right.kind)
            && is_pointer_plus_acc(&args[1])
            && n >= m
        {
            let (m, n) = (*m, *n);
            let sum = n
                .wrapping_sub(m)
                .wrapping_add(1)
                .wrapping_mul(m.wrapping_add(n))
                / 2;
            if args.len() == 3 {
                if let NodeKind::Int(init) = args[2].kind {
                    result = Some(init.wrapping_add(sum));
                }
            } else {
                result = Some(sum);
            }
        }
    }
    if let Some(v) = result {
        patch(node, NodeKind::Int(v));
    }
}

fn is_pointer_plus_acc(node: &Node) -> bool {
    let NodeKind::Predicate(body) = &node.kind else {
        return false;
    };
    let NodeKind::Binary { op, left, right } = &body.kind else {
        return false;
    };
    if op != "+" {
        return false;
    }
    match (&left.kind, &right.kind) {
        (NodeKind::Pointer(a), NodeKind::Pointer(b)) => {
            (a.is_empty() && b == "acc") || (a == "acc" && b.is_empty())
        }
        _ => false,
    }
}

fn apply_sum_predicate(sum: i64, count: i64, pred: &Node) -> Option<i64> {
    let NodeKind::Predicate(body) = &pred.kind else {
        return None;
    };
    if let NodeKind::Pointer(p) = &body.kind
        && p.is_empty()
    {
        return Some(sum);
    }
    let NodeKind::Binary { op, left, right } = &body.kind else {
        return None;
    };
    let (k, pointer_on_left) = match (&left.kind, &right.kind) {
        (NodeKind::Pointer(p), NodeKind::Int(k)) if p.is_empty() => (*k, true),
        (NodeKind::Int(k), NodeKind::Pointer(p)) if p.is_empty() => (*k, false),
        _ => return None,
    };
    match op.as_str() {
        "*" => Some(k.wrapping_mul(sum)),
        "+" => Some(sum.wrapping_add(count.wrapping_mul(k))),
        "-" => {
            if pointer_on_left {
                Some(sum.wrapping_sub(count.wrapping_mul(k)))
            } else {
                Some(count.wrapping_mul(k).wrapping_sub(sum))
            }
        }
        _ => None,
    }
}

fn sum_array_fold(nodes: &[Node]) -> Node {
    if nodes.len() > 2 {
        return Node::new(
            NodeKind::Binary {
                op: "+".into(),
                left: Box::new(nodes[0].clone()),
                right: Box::new(sum_array_fold(&nodes[1..])),
            },
            0,
        );
    }
    Node::new(
        NodeKind::Binary {
            op: "+".into(),
            left: Box::new(nodes[0].clone()),
            right: Box::new(nodes[1].clone()),
        },
        0,
    )
}

fn sum_array(node: &mut Node) {
    let mut new: Option<NodeKind> = None;
    if let NodeKind::Builtin { name, args, .. } = &node.kind
        && name == "sum"
        && args.len() == 1
        && let NodeKind::Array(items) = &args[0].kind
        && items.len() >= 2
    {
        new = Some(sum_array_fold(items).kind);
    }
    if let Some(k) = new {
        patch_copy(node, k);
    }
}

fn sum_map(node: &mut Node) {
    let mut new: Option<NodeKind> = None;
    if let NodeKind::Builtin { name, args, .. } = &node.kind
        && name == "sum"
        && args.len() == 1
        && let NodeKind::Builtin {
            name: mname,
            args: margs,
            ..
        } = &args[0].kind
        && mname == "map"
        && margs.len() == 2
    {
        new = Some(Node::builtin("sum", margs.clone()));
    }
    if let Some(k) = new {
        patch_copy(node, k);
    }
}

fn count_any(node: &mut Node) {
    let mut new: Option<NodeKind> = None;
    if let NodeKind::Binary { op, left, right } = &node.kind
        && let NodeKind::Builtin {
            name, args: cargs, ..
        } = &left.kind
        && name == "count"
        && cargs.len() == 2
        && let NodeKind::Int(v) = right.kind
        && ((op == ">" && v == 0) || (op == ">=" && v == 1))
    {
        new = Some(Node::builtin("any", cargs.clone()));
    }
    if let Some(k) = new {
        patch_copy(node, k);
    }
}

fn count_threshold(node: &mut Node) {
    let NodeKind::Binary { op, left, right } = &mut node.kind else {
        return;
    };
    let NodeKind::Int(v) = right.kind else {
        return;
    };
    let NodeKind::Builtin {
        name,
        args,
        threshold,
        ..
    } = &mut left.kind
    else {
        return;
    };
    if name != "count" || args.len() != 2 || v < 0 {
        return;
    }
    let t = match op.as_str() {
        ">" | "<=" => v.wrapping_add(1),
        ">=" | "<" => v,
        _ => return,
    };
    if t <= 1 {
        return;
    }
    *threshold = Some(t);
}
