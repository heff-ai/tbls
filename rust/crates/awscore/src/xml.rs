//! The parts of Go's `encoding/xml` decoder (tokens of well-formed documents, entity and
//! character references, CDATA, `\r\n` normalization) and of smithy-go's XML protocol code
//! (`ExtractElement`, `GetProtocolErrorInfo`, `NewShapeDeserializerAtElement` and the shape
//! deserializer's struct/scalar reads) that awsQuery responses of STS need. A document Go
//! would report a syntax error for is declined (`Unsupported`), as are aggregate shapes the
//! STS outputs do not have.

use crate::schema::{Member, Model, Shape, Ty};
use crate::sjson::Val;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    Start {
        local: String,
        attrs: Vec<(String, String)>,
    },
    End {
        local: String,
    },
    Text(String),
    /// Comments, processing instructions and directives (`xml.Comment`, `xml.ProcInst`,
    /// `xml.Directive`): their Go type names.
    Other(&'static str),
}

/// Errors: a Go text, or a document this port does not tokenize like Go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XErr {
    /// `io.EOF` at the end of the document.
    Eof,
    Go(String),
    Unsupported(String),
}

pub struct Decoder<'a> {
    s: &'a str,
    i: usize,
    stack: Vec<String>,
    /// A self-closing element's pending end token.
    pending_end: Option<String>,
}

fn unsup<T>(m: &str) -> Result<T, XErr> {
    Err(XErr::Unsupported(format!(
        "an XML document Go's decoder may reject ({m})"
    )))
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')
}

fn local(name: &str) -> String {
    match name.split_once(':') {
        Some((_, l)) if !l.is_empty() => l.to_string(),
        _ => name.to_string(),
    }
}

impl<'a> Decoder<'a> {
    pub fn new(s: &'a str) -> Decoder<'a> {
        Decoder {
            s,
            i: 0,
            stack: Vec::new(),
            pending_end: None,
        }
    }

    fn rest(&self) -> &'a str {
        self.s.get(self.i..).unwrap_or_default()
    }

    fn name(&mut self) -> Result<String, XErr> {
        let r = self.rest();
        let n: usize = r
            .char_indices()
            .find(|(_, c)| !is_name_char(*c))
            .map(|(i, _)| i)
            .unwrap_or(r.len());
        if n == 0 || r.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '.') {
            return unsup("an element name");
        }
        self.i += n;
        Ok(r[..n].to_string())
    }

    fn skip_space(&mut self) {
        let r = self.rest();
        let n = r.len() - r.trim_start_matches([' ', '\t', '\r', '\n']).len();
        self.i += n;
    }

    /// `Decoder.Token()`.
    pub fn token(&mut self) -> Result<Tok, XErr> {
        if let Some(n) = self.pending_end.take() {
            return Ok(Tok::End { local: local(&n) });
        }
        let r = self.rest();
        if r.is_empty() {
            if !self.stack.is_empty() {
                return unsup("an unclosed element");
            }
            return Err(XErr::Eof);
        }
        if let Some(after) = r.strip_prefix("<?") {
            let Some(end) = after.find("?>") else {
                return unsup("an unterminated processing instruction");
            };
            self.i += 2 + end + 2;
            return Ok(Tok::Other("xml.ProcInst"));
        }
        if let Some(after) = r.strip_prefix("<!--") {
            let Some(end) = after.find("-->") else {
                return unsup("an unterminated comment");
            };
            if after[..end].contains("--") {
                return unsup("a comment with --");
            }
            self.i += 4 + end + 3;
            return Ok(Tok::Other("xml.Comment"));
        }
        if let Some(after) = r.strip_prefix("<![CDATA[") {
            let Some(end) = after.find("]]>") else {
                return unsup("an unterminated CDATA section");
            };
            if self.stack.is_empty() {
                return unsup("CDATA outside the root element");
            }
            self.i += 9 + end + 3;
            return Ok(Tok::Text(normalize_newlines(&after[..end])));
        }
        if r.starts_with("<!") {
            return unsup("a directive");
        }
        if let Some(after) = r.strip_prefix("</") {
            self.i += 2;
            let _ = after;
            let n = self.name()?;
            self.skip_space();
            if !self.rest().starts_with('>') {
                return unsup("an end tag");
            }
            self.i += 1;
            match self.stack.pop() {
                Some(open) if open == n => Ok(Tok::End { local: local(&n) }),
                _ => unsup("mismatched end tag"),
            }
        } else if r.starts_with('<') {
            self.i += 1;
            let n = self.name()?;
            let mut attrs = Vec::new();
            loop {
                self.skip_space();
                let r = self.rest();
                if let Some(after) = r.strip_prefix("/>") {
                    let _ = after;
                    self.i += 2;
                    self.pending_end = Some(n.clone());
                    return Ok(Tok::Start {
                        local: local(&n),
                        attrs,
                    });
                }
                if r.starts_with('>') {
                    self.i += 1;
                    self.stack.push(n.clone());
                    return Ok(Tok::Start {
                        local: local(&n),
                        attrs,
                    });
                }
                let an = self.name()?;
                self.skip_space();
                if !self.rest().starts_with('=') {
                    return unsup("an attribute without a value");
                }
                self.i += 1;
                self.skip_space();
                let q = match self.rest().chars().next() {
                    Some(c @ ('"' | '\'')) => c,
                    _ => return unsup("an unquoted attribute"),
                };
                self.i += 1;
                let r = self.rest();
                let Some(end) = r.find(q) else {
                    return unsup("an unterminated attribute");
                };
                let raw = &r[..end];
                if raw.contains('<') {
                    return unsup("'<' in an attribute");
                }
                let v = unescape(raw)?;
                self.i += end + 1;
                if attrs.iter().any(|(k, _): &(String, String)| *k == an) {
                    return unsup("a duplicate attribute");
                }
                attrs.push((an, v));
            }
        } else {
            let end = r.find('<').unwrap_or(r.len());
            let raw = &r[..end];
            self.i += end;
            if self.stack.is_empty() && !raw.trim().is_empty() {
                // Go returns text outside the root as CharData too.
            }
            Ok(Tok::Text(normalize_newlines(&unescape(raw)?)))
        }
    }
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// Entity and character references.
fn unescape(s: &str) -> Result<String, XErr> {
    if !s.contains('&') {
        if s.contains(']') && s.contains("]]>") {
            return unsup("]]> in text");
        }
        return Ok(s.to_string());
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(semi) = after.find(';') else {
            return unsup("an unterminated entity");
        };
        let ent = &after[..semi];
        let c = match ent {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let n = if let Some(h) = ent.strip_prefix("#x") {
                    u32::from_str_radix(h, 16).ok()
                } else if let Some(d) = ent.strip_prefix('#') {
                    d.parse::<u32>().ok()
                } else {
                    None
                };
                match n.and_then(char::from_u32) {
                    Some(c) if c != '\u{0}' => c,
                    _ => return unsup("an unknown entity"),
                }
            }
        };
        out.push(c);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// `GetProtocolErrorInfo`: (code, message); `Err(Eof)` when there is no `<Error>` element.
pub fn protocol_error_info(payload: &str) -> Result<(String, String, Option<String>), XErr> {
    let mut d = Decoder::new(payload);
    let elem_start = loop {
        let at = d.i;
        match d.token()? {
            Tok::Start { local, .. } if local.eq_ignore_ascii_case("Error") => break at,
            _ => continue,
        }
    };
    // The element's direct children named Code / Message (last one wins); the element is
    // kept for modeled errors.
    let (mut code, mut message) = (String::new(), String::new());
    let mut depth = 1;
    let mut cur: Option<String> = None;
    let mut text = String::new();
    let mut end = elem_start;
    while depth > 0 {
        match d.token()? {
            Tok::Start { local, .. } => {
                depth += 1;
                if depth == 2 {
                    cur = Some(local);
                    text.clear();
                }
            }
            Tok::End { .. } => {
                if depth == 2
                    && let Some(c) = cur.take()
                {
                    match c.as_str() {
                        "Code" => code = text.clone(),
                        "Message" => message = text.clone(),
                        _ => {}
                    }
                }
                depth -= 1;
                if depth == 0 {
                    end = d.i;
                }
            }
            Tok::Text(t) => {
                if depth == 2 {
                    text.push_str(&t);
                }
            }
            Tok::Other(_) => {}
        }
    }
    let body = payload.get(elem_start..end).map(str::to_string);
    Ok((code, message, body))
}

/// The smithy XML shape deserializer, positioned at an element.
pub struct Deser<'a> {
    d: Decoder<'a>,
    model: &'a Model,
    peeked: Option<Tok>,
}

fn derr<T>(m: String) -> Result<T, XErr> {
    Err(XErr::Go(m))
}

impl<'a> Deser<'a> {
    /// `NewShapeDeserializerAtElement(payload, name)`.
    pub fn at_element(model: &'a Model, payload: &'a str, name: &str) -> Result<Deser<'a>, XErr> {
        let mut d = Decoder::new(payload);
        loop {
            if let Tok::Start { local, .. } = d.token()?
                && local.eq_ignore_ascii_case(name)
            {
                return Ok(Deser {
                    d,
                    model,
                    peeked: None,
                });
            }
        }
    }

    /// `NewShapeDeserializer(element)` followed by `ReadStruct`'s `ensureStart`.
    pub fn over_element(model: &'a Model, element: &'a str) -> Result<Deser<'a>, XErr> {
        let mut x = Deser {
            d: Decoder::new(element),
            model,
            peeked: None,
        };
        if x.next_start()?.is_none() {
            return derr("expected start element".into());
        }
        Ok(x)
    }

    fn token(&mut self) -> Result<Tok, XErr> {
        if let Some(t) = self.peeked.take() {
            return Ok(t);
        }
        self.d.token()
    }

    /// `nextStart`: the next start element's name, or `None` at an end element.
    fn next_start(&mut self) -> Result<Option<String>, XErr> {
        loop {
            match self.token()? {
                Tok::Start { local, .. } => return Ok(Some(local)),
                Tok::End { .. } => return Ok(None),
                _ => continue,
            }
        }
    }

    fn skip(&mut self) -> Result<(), XErr> {
        let mut depth = 1;
        while depth > 0 {
            match self.token()? {
                Tok::Start { .. } => depth += 1,
                Tok::End { .. } => depth -= 1,
                _ => {}
            }
        }
        Ok(())
    }

    fn chardata(&mut self) -> Result<String, XErr> {
        let mut buf = String::new();
        loop {
            match self.token()? {
                Tok::Text(t) => buf.push_str(&t),
                Tok::End { .. } => return Ok(buf),
                Tok::Start { .. } => return derr("unexpected token xml.StartElement".into()),
                Tok::Other(t) => return derr(format!("unexpected token {t}")),
            }
        }
    }

    /// `ReadStruct` + member loop (the struct's start element was read).
    pub fn read_struct(&mut self, s: &'a Shape) -> Result<Val, XErr> {
        let mut out: Vec<(String, Val)> = Vec::new();
        while let Some(name) = self.next_start()? {
            let Some(m) = s.members.iter().find(|m| {
                m.traits
                    .xml_name
                    .as_deref()
                    .unwrap_or(&m.name)
                    .eq_ignore_ascii_case(&name)
            }) else {
                self.skip()?;
                continue;
            };
            let v = self.read_member(m)?;
            if let Some(slot) = out.iter_mut().find(|(n, _)| *n == m.name) {
                slot.1 = v;
            } else {
                out.push((m.name.clone(), v));
            }
        }
        Ok(Val::Struct(out))
    }

    fn read_member(&mut self, m: &'a Member) -> Result<Val, XErr> {
        let Some(t) = self.model.shape(&m.target) else {
            return Err(XErr::Unsupported(format!("unknown shape {}", m.target)));
        };
        let bits = match t.ty {
            Ty::Structure => return self.read_struct(t),
            Ty::String | Ty::Enum => return Ok(Val::Str(self.chardata()?)),
            Ty::Timestamp => {
                let text = self.chardata()?;
                return match parse_date_time(&text) {
                    Some(n) => Ok(Val::Int(n)),
                    None => Err(XErr::Unsupported(format!(
                        "a date-time Go may parse differently ({text})"
                    ))),
                };
            }
            Ty::Byte => 8,
            Ty::Short => 16,
            Ty::Integer | Ty::IntEnum => 32,
            Ty::Long => 64,
            _ => {
                return Err(XErr::Unsupported(format!("an XML {:?} member", t.ty)));
            }
        };
        let text = self.chardata()?;
        parse_int_bits(&text, bits).map(Val::Int)
    }
}

/// `strconv.ParseInt(s, 10, bits)` with Go's error text.
fn parse_int_bits(s: &str, bits: u32) -> Result<i64, XErr> {
    let q = crate::awscfg::go_quote(s).unwrap_or_default();
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return derr(format!("strconv.ParseInt: parsing {q}: invalid syntax"));
    }
    let v: i128 = s
        .parse()
        .map_err(|_| XErr::Go(format!("strconv.ParseInt: parsing {q}: value out of range")))?;
    let max = (1i128 << (bits - 1)) - 1;
    if v > max || v < -max - 1 {
        return derr(format!("strconv.ParseInt: parsing {q}: value out of range"));
    }
    Ok(v as i64)
}

/// `smithytime.ParseDateTime` for RFC 3339 texts (`Z` or a numeric offset, optional
/// fraction, or no zone): Unix nanoseconds. Anything else: `None`.
pub fn parse_date_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        if !t.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        t.parse().ok()
    };
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') || b.get(10) != Some(&b'T') {
        return None;
    }
    if b.get(13) != Some(&b':') || b.get(16) != Some(&b':') {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let mut i = 19;
    let mut nanos = 0i64;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        let mut j = start;
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j == start || j - start > 9 {
            return None;
        }
        let frac = s.get(start..j)?;
        nanos = frac.parse::<i64>().ok()? * 10i64.pow(9 - (j - start) as u32);
        i = j;
    }
    let offset = match s.get(i..)? {
        "" | "Z" => 0,
        z if z.len() == 6 && (z.starts_with('+') || z.starts_with('-')) && &z[3..4] == ":" => {
            let hh: i64 = z.get(1..3)?.parse().ok()?;
            let mm: i64 = z.get(4..6)?.parse().ok()?;
            if hh > 23 || mm > 59 {
                return None;
            }
            let o = hh * 3600 + mm * 60;
            if z.starts_with('-') { -o } else { o }
        }
        _ => return None,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > *mdays.get(mo as usize - 1)?
        || h > 23
        || mi > 59
        || sec > 59
    {
        return None;
    }
    let days = crate::rt::days_from_civil(y, mo as u32, d as u32);
    // Unix nanoseconds in an i64 cover 1677-09-21..2262-04-11: a date outside that range
    // is None (callers decline it) rather than an overflow.
    (days * 86_400 + h * 3600 + mi * 60 + sec - offset)
        .checked_mul(crate::rt::SECOND)?
        .checked_add(nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let mut d = Decoder::new(
            "<?xml version=\"1.0\"?>\n<a x='1'><b>t &amp; &#65;</b><c/><!-- k --></a>",
        );
        assert_eq!(d.token(), Ok(Tok::Other("xml.ProcInst")));
        assert_eq!(d.token(), Ok(Tok::Text("\n".into())));
        assert!(matches!(d.token(), Ok(Tok::Start { local, .. }) if local == "a"));
        assert!(matches!(d.token(), Ok(Tok::Start { local, .. }) if local == "b"));
        assert_eq!(d.token(), Ok(Tok::Text("t & A".into())));
        assert_eq!(d.token(), Ok(Tok::End { local: "b".into() }));
        assert!(matches!(d.token(), Ok(Tok::Start { local, .. }) if local == "c"));
        assert_eq!(d.token(), Ok(Tok::End { local: "c".into() }));
        assert_eq!(d.token(), Ok(Tok::Other("xml.Comment")));
        assert_eq!(d.token(), Ok(Tok::End { local: "a".into() }));
        assert_eq!(d.token(), Err(XErr::Eof));
    }

    #[test]
    fn error_info() {
        let x = "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no &lt;way&gt;</Message></Error><RequestId>r</RequestId></ErrorResponse>";
        let (c, m, _) = protocol_error_info(x).expect("info");
        assert_eq!((c.as_str(), m.as_str()), ("AccessDenied", "no <way>"));
        assert_eq!(protocol_error_info("Forbidden").err(), Some(XErr::Eof));
    }

    #[test]
    fn dates() {
        assert_eq!(parse_date_time("1970-01-01T00:00:01Z"), Some(1_000_000_000));
        assert_eq!(
            parse_date_time("1970-01-01T00:00:01.5+00:00"),
            Some(1_500_000_000)
        );
        assert_eq!(parse_date_time("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_date_time("yesterday"), None);
        assert_eq!(parse_date_time("0001-01-01T00:00:00Z"), None);
        assert_eq!(parse_date_time("9999-12-31T23:59:59Z"), None);
    }
}
