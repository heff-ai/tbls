//! Port of the `expr/optimizer` passes that apply to non-predicate programs:
//! `inArray`, `fold` (constant folding) and `inRange`.

use crate::ast::{Nature, Node, NodeKind, Ty, walk};
use crate::gomath;
use crate::parser::{LocError, Unsup};
use crate::value::{ArrKind, Fail, Value};
use std::collections::BTreeSet;

pub fn optimize(tree: &mut Node) -> Result<Result<(), LocError>, Unsup> {
    walk(tree, &mut in_array);
    for _ in 0..=1000 {
        let mut applied = false;
        let mut err: Option<LocError> = None;
        let mut unsup: Option<String> = None;
        walk(tree, &mut |n: &mut Node| match fold(n) {
            Ok(Some(true)) => applied = true,
            Ok(_) => {}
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
    Ok(Ok(()))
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
    let mut constant: Option<(Value, Ty)> = None;
    if left.nat.ty == Some(Ty::Int) {
        let mut set = BTreeSet::new();
        let mut all = true;
        for a in items {
            match a.kind {
                NodeKind::Int(i) => {
                    set.insert(i);
                }
                _ => {
                    all = false;
                    break;
                }
            }
        }
        if all {
            constant = Some((Value::IntSet(set), Ty::MapIntSet));
        }
    }
    if constant.is_none() {
        let mut set = BTreeSet::new();
        for a in items {
            match &a.kind {
                NodeKind::Str(s) => {
                    set.insert(s.as_bytes().to_vec());
                }
                _ => return,
            }
        }
        constant = Some((Value::StrSet(set), Ty::MapStrSet));
    }
    let Some((v, ty)) = constant else {
        return;
    };
    let mut c = Node::new(NodeKind::Const(v), 0);
    c.nat = Nature::of(ty);
    let new_left = std::mem::replace(left, Box::new(Node::new(NodeKind::Nil, 0)));
    let nat = node.nat.retyped();
    node.kind = NodeKind::Binary {
        op: "in".into(),
        left: new_left,
        right: Box::new(c),
    };
    node.nat = nat;
}

fn in_range(node: &mut Node) {
    let NodeKind::Binary { op, left, right } = &node.kind else {
        return;
    };
    if op != "in" || left.nat.ty != Some(Ty::Int) {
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
    let nat = node.nat.retyped();
    node.kind = NodeKind::Binary {
        op: "and".into(),
        left: Box::new(ge),
        right: Box::new(le),
    };
    node.nat = nat;
}

enum FoldErr {
    Loc(LocError),
    Unsup(String),
}

fn lit_nature(k: &NodeKind) -> Nature {
    match k {
        NodeKind::Bool(_) => Nature::of(Ty::Bool),
        NodeKind::Int(_) => Nature::of(Ty::Int),
        NodeKind::Float(_) => Nature::of(Ty::Float),
        NodeKind::Str(_) => Nature::of(Ty::Str),
        NodeKind::Const(_) => Nature::of(Ty::ArrAny),
        _ => Nature::unknown(),
    }
}

/// patchWithType
fn patch(node: &mut Node, kind: NodeKind) {
    node.nat = lit_nature(&kind);
    node.kind = kind;
}

/// patchCopyType: replace with a child, keeping location and the old type.
fn patch_copy(node: &mut Node, child: Node) {
    let nat = node.nat.retyped();
    node.kind = child.kind;
    node.nat = nat;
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

fn fold(node: &mut Node) -> Result<Option<bool>, FoldErr> {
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
                return Ok(Some(true));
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
                                let x = match a {
                                    Lit::I(i) => i as f64,
                                    Lit::F(f) => f,
                                };
                                let y = match b {
                                    Lit::I(i) => i as f64,
                                    Lit::F(f) => f,
                                };
                                NodeKind::Float(match op.as_str() {
                                    "+" => x + y,
                                    "-" => x - y,
                                    "*" => x * y,
                                    "/" => x / y,
                                    _ => match gomath::pow(x, y) {
                                        Ok(v) => v,
                                        Err(Fail::Unsup(u)) | Err(Fail::Panic(u)) => {
                                            return Err(FoldErr::Unsup(u));
                                        }
                                    },
                                })
                            }
                        };
                        patch(node, k);
                        return Ok(Some(true));
                    }
                    if op == "+"
                        && let (NodeKind::Str(a), NodeKind::Str(b)) = (&left.kind, &right.kind)
                    {
                        let s = format!("{a}{b}");
                        patch(node, NodeKind::Str(s));
                        return Ok(Some(true));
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
                        return Ok(Some(true));
                    }
                }
                "and" | "&&" => {
                    let a = boolv(left);
                    let b = boolv(right);
                    if a == Some(true) {
                        let r = (**right).clone();
                        patch_copy(node, r);
                        return Ok(Some(true));
                    } else if b == Some(true) {
                        let l = (**left).clone();
                        patch_copy(node, l);
                        return Ok(Some(true));
                    } else if a == Some(false) || b == Some(false) {
                        patch(node, NodeKind::Bool(false));
                        return Ok(Some(true));
                    }
                }
                "or" | "||" => {
                    let a = boolv(left);
                    let b = boolv(right);
                    if a == Some(false) {
                        let r = (**right).clone();
                        patch_copy(node, r);
                        return Ok(Some(true));
                    } else if b == Some(false) {
                        let l = (**left).clone();
                        patch_copy(node, l);
                        return Ok(Some(true));
                    } else if a == Some(true) || b == Some(true) {
                        patch(node, NodeKind::Bool(true));
                        return Ok(Some(true));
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
                        return Ok(Some(true));
                    }
                }
                _ => {}
            }
        }
        NodeKind::Array(items) => {
            if !items.is_empty() {
                let mut vals = Vec::with_capacity(items.len());
                for a in items.iter() {
                    match &a.kind {
                        NodeKind::Int(i) => vals.push(Value::Int(*i)),
                        NodeKind::Float(f) => vals.push(Value::Float(*f)),
                        NodeKind::Str(s) => vals.push(Value::s(s)),
                        NodeKind::Bool(b) => vals.push(Value::Bool(*b)),
                        _ => return Ok(None),
                    }
                }
                patch(
                    node,
                    NodeKind::Const(Value::Arr {
                        kind: ArrKind::Any,
                        items: vals,
                        is_nil: false,
                    }),
                );
                return Ok(Some(true));
            }
        }
        _ => {}
    }
    Ok(None)
}
