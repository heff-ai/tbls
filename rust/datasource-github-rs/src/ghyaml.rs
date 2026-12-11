//! go-gh's `internal/yamlmap` over `gopkg.in/yaml.v3` (`yaml.Unmarshal` into a `yaml.Node`),
//! as `config.Read` uses it for `config.yml` and `hosts.yml`.
//!
//! The YAML is parsed by `libyaml-safer` (a pure-Rust port of libyaml, whose scanner and
//! parser yaml.v3 itself is a Go port of) into yaml.v3's node tree for the first document:
//! scalars keep their text (`Value`: `~` stays `~`, an empty value is ""), aliases keep
//! their anchor name as `Value` and no content (yaml.v3 does not expand them in a `Node`),
//! mappings and sequences their `Content` in document order (duplicate keys kept: yamlmap's
//! `FindEntry` takes the first). Any YAML error, an alias to an unknown anchor, or a root
//! that is not a mapping is an error (`ErrInvalidYaml` / `ErrInvalidFormat`).

use libyaml_safer::{EventData, Parser};

/// `yaml.Kind` (the kinds yamlmap can meet below the document).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Scalar,
    Mapping,
    Sequence,
    Alias,
}

/// A `yaml.Node`: its kind, `Value` and `Content`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub kind: Kind,
    pub value: String,
    pub content: Vec<Node>,
}

impl Node {
    /// `yamlmap.MapValue()`.
    pub fn map(content: Vec<Node>) -> Node {
        Node {
            kind: Kind::Mapping,
            value: String::new(),
            content,
        }
    }

    /// `yamlmap.StringValue(v)`.
    pub fn scalar(v: &str) -> Node {
        Node {
            kind: Kind::Scalar,
            value: v.to_string(),
            content: Vec::new(),
        }
    }

    /// `Map.FindEntry(key)`: the node after the first even-indexed content node whose
    /// `Value` is `key` (on a sequence this compares its even-indexed items, as Go does).
    pub fn find(&self, key: &str) -> Option<&Node> {
        let mut it = self.content.iter();
        while let Some(k) = it.next() {
            let v = it.next();
            if k.value == key {
                return v;
            }
        }
        None
    }

    /// `Map.Keys()`: the `Value` of every even-indexed content node.
    pub fn keys(&self) -> Vec<&str> {
        self.content
            .iter()
            .step_by(2)
            .map(|k| k.value.as_str())
            .collect()
    }

    /// `Map.Empty()`.
    pub fn is_empty(&self) -> bool {
        self.content.is_empty()
    }
}

/// Why `yamlmap.Unmarshal` failed (both make `config.Read` fail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnmarshalError {
    /// `ErrInvalidYaml` (with the parser's reason, for diagnostics only).
    InvalidYaml(String),
    /// `ErrInvalidFormat`: the document's root is not a mapping.
    InvalidFormat,
}

struct Builder<'a> {
    parser: Parser<&'a mut &'a [u8]>,
    anchors: std::collections::HashSet<String>,
    depth: usize,
}

/// yaml.v3's parser refuses documents nested deeper than this.
const MAX_DEPTH: usize = 10_000;

impl Builder<'_> {
    fn next(&mut self) -> Result<EventData, UnmarshalError> {
        self.parser
            .parse()
            .map(|e| e.data)
            .map_err(|e| UnmarshalError::InvalidYaml(e.to_string()))
    }

    fn anchor(&mut self, a: Option<String>) {
        if let Some(a) = a {
            self.anchors.insert(a);
        }
    }

    /// The node starting with `ev`.
    fn node(&mut self, ev: EventData) -> Result<Node, UnmarshalError> {
        match ev {
            EventData::Scalar { anchor, value, .. } => {
                self.anchor(anchor);
                Ok(Node::scalar(&value))
            }
            EventData::Alias { anchor } => {
                if !self.anchors.contains(&anchor) {
                    return Err(UnmarshalError::InvalidYaml(format!(
                        "unknown anchor '{anchor}' referenced"
                    )));
                }
                Ok(Node {
                    kind: Kind::Alias,
                    value: anchor,
                    content: Vec::new(),
                })
            }
            EventData::SequenceStart { .. } | EventData::MappingStart { .. } => {
                let (kind, anchor) = match ev {
                    EventData::SequenceStart { anchor, .. } => (Kind::Sequence, anchor),
                    EventData::MappingStart { anchor, .. } => (Kind::Mapping, anchor),
                    _ => (Kind::Mapping, None),
                };
                self.anchor(anchor);
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(UnmarshalError::InvalidYaml(
                        "exceeded max depth of 10000".into(),
                    ));
                }
                let mut content = Vec::new();
                loop {
                    let ev = self.next()?;
                    if matches!(ev, EventData::SequenceEnd | EventData::MappingEnd) {
                        break;
                    }
                    content.push(self.node(ev)?);
                }
                self.depth -= 1;
                Ok(Node {
                    kind,
                    value: String::new(),
                    content,
                })
            }
            other => Err(UnmarshalError::InvalidYaml(format!(
                "unexpected event {other:?}"
            ))),
        }
    }
}

/// `yamlmap.Unmarshal(data)`: the root mapping of the first document (an empty mapping for
/// a stream without documents). The vendored scanner keeps yaml.v3's two tokens of lookahead,
/// so a scanning error just after the first document's root fails the whole `Unmarshal` as
/// in Go.
pub fn unmarshal(data: &[u8]) -> Result<Node, UnmarshalError> {
    // yaml.v3's newParser: an empty input is read as "\n".
    let mut input: &[u8] = if data.is_empty() { b"\n" } else { data };
    let mut b = Builder {
        parser: Parser::new(),
        anchors: std::collections::HashSet::new(),
        depth: 0,
    };
    b.parser.set_input_string(&mut input);
    let unexpected = |e: &EventData| UnmarshalError::InvalidYaml(format!("unexpected event {e:?}"));
    match b.next()? {
        EventData::StreamStart { .. } => {}
        other => return Err(unexpected(&other)),
    }
    match b.next()? {
        EventData::StreamEnd => return Ok(Node::map(Vec::new())),
        EventData::DocumentStart { .. } => {}
        other => return Err(unexpected(&other)),
    }
    let ev = b.next()?;
    let root = b.node(ev)?;
    // yaml.v3's document(): the DOCUMENT-END event must parse too.
    match b.next()? {
        EventData::DocumentEnd { .. } => {}
        other => return Err(unexpected(&other)),
    }
    if root.kind != Kind::Mapping {
        return Err(UnmarshalError::InvalidFormat);
    }
    Ok(root)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// The probe's JSON for a node: `{"k": kind, "v": value, "c": [...]}`.
    fn to_json(n: &Node) -> String {
        let k = match n.kind {
            Kind::Scalar => "s",
            Kind::Mapping => "m",
            Kind::Sequence => "q",
            Kind::Alias => "a",
        };
        let mut s = format!(
            "{{\"k\":\"{k}\",\"v\":{}",
            ::gojson::quote::quote_str(&n.value)
        );
        if !n.content.is_empty() {
            let c: Vec<String> = n.content.iter().map(to_json).collect();
            s.push_str(&format!(",\"c\":[{}]", c.join(",")));
        }
        s.push('}');
        s
    }

    /// Canonical form of a probe JSON value (keys in order, strings re-quoted).
    fn canon(n: &::gojson::Node) -> String {
        match &n.kind {
            ::gojson::Kind::Object(m) => {
                let parts: Vec<String> = m
                    .iter()
                    .map(|(k, v)| format!("{}:{}", ::gojson::quote::quote_str(k), canon(v)))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
            ::gojson::Kind::Array(a) => {
                format!("[{}]", a.iter().map(canon).collect::<Vec<_>>().join(","))
            }
            ::gojson::Kind::String(s) => ::gojson::quote::quote_str(s),
            ::gojson::Kind::Number(n) => n.clone(),
            ::gojson::Kind::Bool(b) => b.to_string(),
            ::gojson::Kind::Null => "null".into(),
        }
    }

    /// `tests/fixtures/ghyaml_corpus.jsonl`: YAML documents (hand-written gh files with every
    /// formerly declined feature, and random fragments) with what yaml.v3 v3.0.1 +
    /// go-gh's yamlmap (Go 1.27.3) gives for them.
    #[test]
    fn corpus_matches_yaml_v3() {
        // GHYAML_CORPUS=<file> checks another corpus in the same format (e.g. more seeds of
        // tests/probes/gen_ghyaml.py run through ghyaml_probe.go.txt).
        let extra = std::env::var("GHYAML_CORPUS")
            .ok()
            .map(|p| std::fs::read_to_string(p).unwrap());
        let corpus = extra
            .as_deref()
            .unwrap_or(include_str!("../tests/fixtures/ghyaml_corpus.jsonl"));
        let mut mismatches = Vec::new();
        let mut n = 0;
        for line in corpus.lines() {
            let rec = ::gojson::parse(line.as_bytes()).unwrap();
            let ::gojson::Kind::Object(m) = &rec.kind else {
                panic!("{line}")
            };
            let data = match &m[0].1.kind {
                ::gojson::Kind::String(s) => s.clone(),
                _ => panic!("{line}"),
            };
            let want = canon(&m[1].1);
            let got = match unmarshal(data.as_bytes()) {
                Ok(node) => canon(&::gojson::parse(to_json(&node).as_bytes()).unwrap()),
                Err(UnmarshalError::InvalidYaml(_)) => r#"{"err":"invalid yaml"}"#.to_string(),
                Err(UnmarshalError::InvalidFormat) => r#"{"err":"invalid format"}"#.to_string(),
            };
            n += 1;
            // ErrInvalidYaml and ErrInvalidFormat both make config.Read fail the same way.
            let err = |s: &str| s.starts_with("{\"err\"");
            if got != want && !(err(&got) && err(&want)) {
                mismatches.push(format!("{data:?}: go {want} rust {got}"));
            }
        }
        assert!(n > 1000);
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }
}
