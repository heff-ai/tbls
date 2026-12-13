//! What go-graphviz (Graphviz 12.1.2 as WASM) reports for a DOT, on top of graphviz-pure
//! (Graphviz 16.1.0).
//!
//! go-graphviz silences Graphviz (`agseterr(AGMAX)`), so every `agerr` message goes to
//! Graphviz's message file. tbls' `render` closes the context after writing the image; when
//! Graphviz counted an error (`gvFreeContext` returns `graphviz_errors + agerrors()`),
//! go-graphviz returns `aglasterr()`: the last message that was not a continuation
//! (`AGPREV`) together with its continuations, without the `Error: `/`Warning: ` prefix. tbls
//! then fails with it (exit 1) after the image was written.
//!
//! The usual cause in tbls is a schema holding text that is not UTF-8 (ADR-018): expat
//! rejects the HTML label of every node (and foreign-key edge label) holding such bytes
//! (`not well-formed (invalid token) in line N` + the lexer's context + `in label of node
//! NAME`), Graphviz falls back to a plain label, and an edge naming a port of such a node
//! warns `node NAME, port PORT unrecognized`, typically the last message. graphviz-pure
//! reports the same messages in the same order (checked against go-graphviz, see the README),
//! and the vendored graphviz-pure-core keeps their bytes (`diag::capture_raw`, PATCHES.md).
//!
//! One difference is bridged here: Graphviz 12.1.2's HTML grammar rejects an empty text
//! element (`<font ...></font>`, `<b/>`: `textitem` needs text) with `syntax error in line N`,
//! which Graphviz 16 accepts. Such a label is replaced, before graphviz-pure sees it, by a
//! sentinel label graphviz-pure rejects at the same point of the message sequence, and the
//! sentinel's two messages are replaced by Graphviz 12's.

use graphviz_pure_core::diag::{AgErrLevel, RawMessage};

/// The text elements Graphviz 12.1.2's `htmlparse.y` only accepts around text
/// (`textitem: font text n_font | bold text n_bold | ...`).
pub(crate) const TEXT_ELEMENTS: [&str; 8] = ["font", "b", "i", "u", "o", "s", "sub", "sup"];

/// The raw-byte char of byte 0xFF in graphviz-pure's decoded strings (`charset::raw_char`).
const RAW_FF: char = '\u{10FFFF}';

/// A label replaced by a sentinel: the marker its context message holds and the two
/// messages Graphviz 12 writes instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sentinel {
    marker: Vec<u8>,
    error: Vec<u8>,
    context: Vec<u8>,
}

/// One chunk of `htmllex.c`'s `findNext`: a tag (`<` to `>`, or a comment) or the text up
/// to the next `<`. Byte offsets into the label (decoded form).
fn chunks(label: &str) -> Vec<(usize, usize)> {
    let b = label.as_bytes();
    let mut out = Vec::new();
    let mut s = 0;
    while s < b.len() {
        let mut t = s + 1;
        if b[s] == b'<' {
            if b[t..].starts_with(b"!--") {
                t = match label[t + 3..].find("-->") {
                    Some(i) => t + 3 + i + 3,
                    None => b.len(),
                };
            } else {
                while t < b.len() && b[t] != b'>' {
                    t += 1;
                }
                if t < b.len() {
                    t += 1;
                }
            }
        } else {
            t = s;
            while t < b.len() && b[t] != b'<' {
                t += 1;
            }
        }
        out.push((s, t));
        s = t;
    }
    out
}

/// The tag name of a start tag chunk (`<font ...>` → `font`) and whether it closes itself.
fn start_tag(chunk: &str) -> Option<(&str, bool)> {
    let rest = chunk.strip_prefix('<')?;
    if rest.starts_with('/') || rest.starts_with('!') {
        return None;
    }
    let n = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
    let name = &rest[..n];
    let after = rest.as_bytes().get(n).copied();
    if !matches!(after, Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')) {
        return None;
    }
    Some((name, chunk.trim_end_matches('>').ends_with('/')))
}

/// Whether `chunk` is the end tag `</name>` (ASCII case-insensitive, blanks before `>`).
fn is_end_tag(chunk: &str, name: &str) -> bool {
    let Some(rest) = chunk.strip_prefix("</") else {
        return false;
    };
    if !rest
        .get(..name.len())
        .is_some_and(|n| n.eq_ignore_ascii_case(name))
    {
        return false;
    }
    chunk
        .get(2 + name.len()..)
        .is_some_and(|t| t.trim_start() == ">")
}

/// Where expat stops on `label`: the offset of the first byte that is not well-formed XML
/// character data (a byte that is not UTF-8, or a character XML 1.0 does not allow).
fn first_invalid(label: &str) -> Option<usize> {
    label.char_indices().find_map(|(i, c)| {
        let bad = matches!(c, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}')
            || c == '\u{FFFE}'
            || c == '\u{FFFF}'
            || u32::from(c) >= 0x10_FF00;
        bad.then_some(i)
    })
}

/// Graphviz 12.1.2's syntax error for an empty text element in `label` (the content of an
/// HTML string, decoded form), if it fails there before anything else: `(line, context)`.
fn empty_element_error(label: &str) -> Option<(usize, String)> {
    let cs = chunks(label);
    let invalid = first_invalid(label).unwrap_or(usize::MAX);
    for (i, &(s, e)) in cs.iter().enumerate() {
        let Some((name, self_closing)) = start_tag(&label[s..e]) else {
            continue;
        };
        if !TEXT_ELEMENTS.iter().any(|t| t.eq_ignore_ascii_case(name)) {
            continue;
        }
        // The chunk the parser fails on: the start tag itself when it closes itself, else
        // the end tag right after it (text of control characters only is dropped).
        let mut j = i;
        if !self_closing {
            j = i + 1;
            while let Some(&(ts, te)) = cs.get(j) {
                let t = &label[ts..te];
                if !t.starts_with('<') && t.bytes().all(|c| c < b' ') {
                    j += 1;
                } else {
                    break;
                }
            }
            match cs.get(j) {
                Some(&(ts, te)) if is_end_tag(&label[ts..te], name) => {}
                _ => continue,
            }
        }
        let (fs, fe) = cs[j];
        if invalid < fe {
            // expat stops first (a chunk is parsed before the grammar sees its tokens).
            return None;
        }
        let ps = if j > 0 { cs[j - 1].0 } else { fs };
        let line = 1 + label[..fs].matches('\n').count();
        return Some((line, label[ps..fe].to_string()));
    }
    None
}

/// The DOT (graphviz-pure's decoded form) with every HTML label Graphviz 12.1.2 rejects for
/// an empty text element replaced by a sentinel, and the sentinels.
pub(crate) fn bridge_html_labels(dot: &str) -> (String, Vec<Sentinel>) {
    let b = dot.as_bytes();
    let mut out = String::with_capacity(dot.len());
    let mut sentinels = Vec::new();
    let mut last = 0;
    let mut i = 0;
    let mut line_start = true;
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                line_start = false;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = match dot[i + 2..].find("*/") {
                    Some(k) => i + 2 + k + 2,
                    None => b.len(),
                };
            }
            b'#' if line_start => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'<' => {
                let start = i;
                let mut depth = 0usize;
                while i < b.len() {
                    match b[i] {
                        b'<' => depth += 1,
                        b'>' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                let end = i.min(b.len());
                i = end + 1;
                let label = &dot[start + 1..end];
                if let Some((line, context)) = empty_element_error(label) {
                    let n = sentinels.len();
                    let marker = format!("tblsGraphviz12Sentinel{n}");
                    out.push_str(&dot[last..start]);
                    out.push_str(&format!("<<b>{marker}{RAW_FF}</b>>"));
                    last = (end + 1).min(b.len());
                    let mut m = marker.into_bytes();
                    m.push(0xFF);
                    sentinels.push(Sentinel {
                        marker: m,
                        error: format!("syntax error in line {line} \n").into_bytes(),
                        context: [
                            b"... ".as_slice(),
                            &graphviz_pure_core::charset::encode(&context),
                            b" ...\n",
                        ]
                        .concat(),
                    });
                }
                line_start = false;
            }
            b'\n' => {
                i += 1;
                line_start = true;
            }
            c => {
                if !c.is_ascii_whitespace() {
                    line_start = false;
                }
                i += 1;
            }
        }
    }
    out.push_str(&dot[last.min(dot.len())..]);
    (out, sentinels)
}

/// The messages with each sentinel's error and context replaced by Graphviz 12's.
fn substitute(mut log: Vec<RawMessage>, sentinels: &[Sentinel]) -> Vec<RawMessage> {
    for s in sentinels {
        let Some(k) = log.iter().position(|m| {
            m.level == AgErrLevel::Prev
                && m.bytes
                    .windows(s.marker.len())
                    .any(|w| w == s.marker.as_slice())
        }) else {
            continue;
        };
        log[k].bytes = s.context.clone();
        if let Some(e) = k.checked_sub(1).and_then(|e| log.get_mut(e)) {
            e.bytes = s.error.clone();
        }
    }
    log
}

/// go-graphviz's error after the render: `aglasterr()` when Graphviz counted an error, as
/// Go's bytes.
pub(crate) fn last_error(log: Vec<RawMessage>, sentinels: &[Sentinel]) -> Option<Vec<u8>> {
    let log = substitute(log, sentinels);
    let failed = log
        .iter()
        .any(|m| matches!(m.level, AgErrLevel::Err | AgErrLevel::Max));
    if !failed {
        return None;
    }
    Some(last_message(&log))
}

/// `aglasterr()`: the last message that is not a continuation, with its continuations.
pub(crate) fn last_message(log: &[RawMessage]) -> Vec<u8> {
    let start = log
        .iter()
        .rposition(|m| m.level != AgErrLevel::Prev)
        .unwrap_or(0);
    log.get(start..)
        .unwrap_or_default()
        .iter()
        .flat_map(|m| m.bytes.iter().copied())
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn empty_elements_are_graphviz_12_syntax_errors() {
        let label = "<table>\n <tr><td><font face=\"Arial Bold\" point-size=\"18\"></font>&nbsp;</td></tr></table>";
        let (line, ctx) = empty_element_error(label).expect("error");
        assert_eq!(line, 2);
        assert_eq!(ctx, "<font face=\"Arial Bold\" point-size=\"18\"></font>");
        assert_eq!(
            empty_element_error("<td>x<b>\n</b></td>"),
            Some((2, "\n</b>".to_string()))
        );
        assert_eq!(
            empty_element_error("<td>x<b/></td>"),
            Some((1, "x<b/>".to_string()))
        );
        assert_eq!(empty_element_error("<td><font> </font></td>"), None);
        assert_eq!(empty_element_error("<td>x</td>"), None);
        // expat stops first on an invalid byte before the element.
        assert_eq!(
            empty_element_error("<td port=\"a\u{10FFFF}\"><font></font></td>"),
            None
        );
        // ... but not on one after it.
        assert!(empty_element_error("<td><font></font>a\u{10FFFF}</td>").is_some());
    }

    #[test]
    fn sentinel_replaces_the_label_only() {
        let dot = "digraph g { \"a\" [label=<<table><tr><td><b></b></td></tr></table>>]; \"<b></b>\" [label=\"<b></b>\"]; }";
        let (out, s) = bridge_html_labels(dot);
        assert_eq!(s.len(), 1);
        assert_eq!(
            out,
            "digraph g { \"a\" [label=<<b>tblsGraphviz12Sentinel0\u{10FFFF}</b>>]; \"<b></b>\" [label=\"<b></b>\"]; }"
        );
        assert_eq!(s[0].error, b"syntax error in line 1 \n");
        assert_eq!(s[0].context, b"... <b></b> ...\n");
    }

    #[test]
    fn last_error_is_the_last_message_with_its_continuations() {
        let m = |level, s: &str| RawMessage {
            level,
            bytes: s.as_bytes().to_vec(),
        };
        let log = vec![
            m(AgErrLevel::Err, "e1\n"),
            m(AgErrLevel::Prev, "c1\n"),
            m(AgErrLevel::Warn, "w\n"),
            m(AgErrLevel::Err, "e2\n"),
            m(AgErrLevel::Prev, "c2\n"),
        ];
        assert_eq!(last_error(log.clone(), &[]), Some(b"e2\nc2\n".to_vec()));
        assert_eq!(last_error(log[2..3].to_vec(), &[]), None);
        let mut l = log[..3].to_vec();
        l.push(m(AgErrLevel::Warn, "w2\n"));
        assert_eq!(last_error(l, &[]), Some(b"w2\n".to_vec()));
    }
}
