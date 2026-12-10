//! Port of `text/template/parse/node.go`: the parse tree and its `String()` forms (used in
//! execution error contexts).

/// Delimiters of the tree a node belongs to (for `String()` of control nodes).
#[derive(Debug, Clone)]
pub struct Delims {
    pub left: String,
    pub right: String,
}

#[derive(Debug, Clone)]
pub struct List {
    pub pos: usize,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone)]
pub struct Branch {
    pub pos: usize,
    pub line: usize,
    pub pipe: Pipe,
    pub list: List,
    pub else_list: Option<List>,
}

#[derive(Debug, Clone)]
pub enum Node {
    Text {
        pos: usize,
        text: String,
    },
    Action {
        pos: usize,
        line: usize,
        pipe: Pipe,
    },
    Comment {
        pos: usize,
        text: String,
    },
    If(Branch),
    Range(Branch),
    With(Branch),
    Template {
        pos: usize,
        line: usize,
        name: String,
        pipe: Option<Pipe>,
    },
    Break {
        pos: usize,
        line: usize,
    },
    Continue {
        pos: usize,
        line: usize,
    },
    List(List),
    /// `{{end}}` (parser only).
    End {
        pos: usize,
    },
    /// `{{else}}` (parser only).
    Else {
        pos: usize,
        line: usize,
    },
}

#[derive(Debug, Clone)]
pub struct Pipe {
    pub pos: usize,
    pub line: usize,
    pub is_assign: bool,
    pub decl: Vec<VarNode>,
    pub cmds: Vec<Command>,
}

#[derive(Debug, Clone)]
pub struct VarNode {
    pub pos: usize,
    pub ident: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Command {
    pub pos: usize,
    pub args: Vec<Arg>,
}

/// A number constant (Go `NumberNode`).
#[derive(Debug, Clone, Default)]
pub struct Number {
    pub pos: usize,
    pub is_int: bool,
    pub is_uint: bool,
    pub is_float: bool,
    pub is_complex: bool,
    pub int64: i64,
    pub uint64: u64,
    pub float64: f64,
    pub complex: (f64, f64),
    pub text: String,
}

#[derive(Debug, Clone)]
pub enum Arg {
    Identifier {
        pos: usize,
        ident: String,
    },
    Variable(VarNode),
    Dot {
        pos: usize,
    },
    Nil {
        pos: usize,
    },
    Field {
        pos: usize,
        ident: Vec<String>,
    },
    Chain {
        pos: usize,
        node: Box<Arg>,
        field: Vec<String>,
    },
    Bool {
        pos: usize,
        val: bool,
    },
    Number(Number),
    String {
        pos: usize,
        quoted: String,
        text: String,
    },
    Pipe(Box<Pipe>),
}

impl Arg {
    pub fn pos(&self) -> usize {
        match self {
            Arg::Identifier { pos, .. }
            | Arg::Dot { pos }
            | Arg::Nil { pos }
            | Arg::Field { pos, .. }
            | Arg::Chain { pos, .. }
            | Arg::Bool { pos, .. }
            | Arg::String { pos, .. } => *pos,
            Arg::Variable(v) => v.pos,
            Arg::Number(n) => n.pos,
            Arg::Pipe(p) => p.pos,
        }
    }

    pub fn write_to(&self, sb: &mut String, d: &Delims) {
        match self {
            Arg::Identifier { ident, .. } => sb.push_str(ident),
            Arg::Variable(v) => v.write_to(sb),
            Arg::Dot { .. } => sb.push('.'),
            Arg::Nil { .. } => sb.push_str("nil"),
            Arg::Field { ident, .. } => {
                for id in ident {
                    sb.push('.');
                    sb.push_str(id);
                }
            }
            Arg::Chain { node, field, .. } => {
                if let Arg::Pipe(p) = &**node {
                    sb.push('(');
                    p.write_to(sb, d);
                    sb.push(')');
                } else {
                    node.write_to(sb, d);
                }
                for f in field {
                    sb.push('.');
                    sb.push_str(f);
                }
            }
            Arg::Bool { val, .. } => sb.push_str(if *val { "true" } else { "false" }),
            Arg::Number(n) => sb.push_str(&n.text),
            Arg::String { quoted, .. } => sb.push_str(quoted),
            Arg::Pipe(p) => p.write_to(sb, d),
        }
    }

    pub fn string(&self, d: &Delims) -> String {
        let mut s = String::new();
        self.write_to(&mut s, d);
        s
    }

    /// Go's `Node.Type()` grouping used by the parser checks.
    pub fn is_literal_like(&self) -> bool {
        matches!(
            self,
            Arg::Bool { .. }
                | Arg::Dot { .. }
                | Arg::Nil { .. }
                | Arg::Number(_)
                | Arg::String { .. }
        )
    }
}

impl VarNode {
    pub fn write_to(&self, sb: &mut String) {
        for (i, id) in self.ident.iter().enumerate() {
            if i > 0 {
                sb.push('.');
            }
            sb.push_str(id);
        }
    }
}

impl Pipe {
    pub fn write_to(&self, sb: &mut String, d: &Delims) {
        if !self.decl.is_empty() {
            for (i, v) in self.decl.iter().enumerate() {
                if i > 0 {
                    sb.push_str(", ");
                }
                v.write_to(sb);
            }
            sb.push_str(if self.is_assign { " = " } else { " := " });
        }
        for (i, c) in self.cmds.iter().enumerate() {
            if i > 0 {
                sb.push_str(" | ");
            }
            c.write_to(sb, d);
        }
    }

    pub fn string(&self, d: &Delims) -> String {
        let mut s = String::new();
        self.write_to(&mut s, d);
        s
    }
}

impl Command {
    pub fn write_to(&self, sb: &mut String, d: &Delims) {
        for (i, a) in self.args.iter().enumerate() {
            if i > 0 {
                sb.push(' ');
            }
            if let Arg::Pipe(p) = a {
                sb.push('(');
                p.write_to(sb, d);
                sb.push(')');
                continue;
            }
            a.write_to(sb, d);
        }
    }

    pub fn string(&self, d: &Delims) -> String {
        let mut s = String::new();
        self.write_to(&mut s, d);
        s
    }
}

impl List {
    pub fn write_to(&self, sb: &mut String, d: &Delims) {
        for n in &self.nodes {
            n.write_to(sb, d);
        }
    }
}

impl Node {
    pub fn pos(&self) -> usize {
        match self {
            Node::Text { pos, .. }
            | Node::Action { pos, .. }
            | Node::Comment { pos, .. }
            | Node::Template { pos, .. }
            | Node::Break { pos, .. }
            | Node::Continue { pos, .. }
            | Node::End { pos }
            | Node::Else { pos, .. } => *pos,
            Node::If(b) | Node::Range(b) | Node::With(b) => b.pos,
            Node::List(l) => l.pos,
        }
    }

    pub fn write_to(&self, sb: &mut String, d: &Delims) {
        match self {
            Node::Text { text, .. } => sb.push_str(text),
            Node::Action { pipe, .. } => {
                sb.push_str(&d.left);
                pipe.write_to(sb, d);
                sb.push_str(&d.right);
            }
            Node::Comment { text, .. } => {
                sb.push_str(&d.left);
                sb.push_str(text);
                sb.push_str(&d.right);
            }
            Node::If(b) => b.write_to(sb, d, "if"),
            Node::Range(b) => b.write_to(sb, d, "range"),
            Node::With(b) => b.write_to(sb, d, "with"),
            Node::Template { name, pipe, .. } => {
                sb.push_str(&d.left);
                sb.push_str("template ");
                sb.push_str(&crate::lex::go_quote(name));
                if let Some(p) = pipe {
                    sb.push(' ');
                    p.write_to(sb, d);
                }
                sb.push_str(&d.right);
            }
            Node::Break { .. } => {
                sb.push_str(&d.left);
                sb.push_str("break");
                sb.push_str(&d.right);
            }
            Node::Continue { .. } => {
                sb.push_str(&d.left);
                sb.push_str("continue");
                sb.push_str(&d.right);
            }
            Node::List(l) => l.write_to(sb, d),
            Node::End { .. } => {
                sb.push_str(&d.left);
                sb.push_str("end");
                sb.push_str(&d.right);
            }
            Node::Else { .. } => {
                sb.push_str(&d.left);
                sb.push_str("else");
                sb.push_str(&d.right);
            }
        }
    }

    pub fn string(&self, d: &Delims) -> String {
        let mut s = String::new();
        self.write_to(&mut s, d);
        s
    }
}

impl Branch {
    fn write_to(&self, sb: &mut String, d: &Delims, name: &str) {
        sb.push_str(&d.left);
        sb.push_str(name);
        sb.push(' ');
        self.pipe.write_to(sb, d);
        sb.push_str(&d.right);
        self.list.write_to(sb, d);
        if let Some(e) = &self.else_list {
            sb.push_str(&d.left);
            sb.push_str("else");
            sb.push_str(&d.right);
            e.write_to(sb, d);
        }
        sb.push_str(&d.left);
        sb.push_str("end");
        sb.push_str(&d.right);
    }
}

/// Go `parse.IsEmptyTree`.
pub fn is_empty_tree(n: &List) -> bool {
    n.nodes.iter().all(|node| match node {
        Node::Comment { .. } => true,
        Node::List(l) => is_empty_tree(l),
        Node::Text { text, .. } => text.trim_matches(go_space).is_empty(),
        _ => false,
    })
}

/// `bytes.TrimSpace`'s notion of space (`unicode.IsSpace`).
fn go_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}
