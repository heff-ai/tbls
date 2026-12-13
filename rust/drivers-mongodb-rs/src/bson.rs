//! The BSON subset the driver reads and writes: a strict decoder for every BSON type (server
//! replies, sampled documents, index key documents), an encoder for the command documents the
//! driver sends, and the two Go renderings tbls prints: `bsoncore.Document.String()` (index
//! definitions) and the `%T`-based type names of `drivers/mongodb` `listFields`.

use schema_rs::{Error, Result};

/// One BSON value. Strings keep their raw bytes (Go strings are byte strings).
#[derive(Debug, Clone, PartialEq)]
pub enum Bson {
    Double(f64),
    String(Vec<u8>),
    Document(Document),
    Array(Document),
    Binary(u8, Vec<u8>),
    Undefined,
    ObjectId([u8; 12]),
    Boolean(bool),
    DateTime(i64),
    Null,
    Regex(Vec<u8>, Vec<u8>),
    DbPointer(Vec<u8>, [u8; 12]),
    JavaScript(Vec<u8>),
    Symbol(Vec<u8>),
    CodeWithScope(Vec<u8>, Document),
    Int32(i32),
    Timestamp(u32, u32),
    Int64(i64),
    Decimal128([u8; 16]),
    MinKey,
    MaxKey,
}

/// A BSON string from a Go string held in a Rust `String` (escapes stand for the bytes that
/// are not UTF-8, ADR-018): the bytes Go sends.
pub fn go_str(s: &str) -> Bson {
    Bson::String(schema_rs::gostr::unescape(s).into_owned())
}

/// A BSON document (or array: keys "0", "1", ...) in wire order; keys are raw bytes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Document(pub Vec<(Vec<u8>, Bson)>);

impl Document {
    /// An empty document.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append an element (builder style). The key is a Go string (escapes stand for its
    /// bytes, ADR-018).
    pub fn with(mut self, key: &str, value: Bson) -> Self {
        self.push(key, value);
        self
    }

    /// Append an element (the key a Go string, as in [`Document::with`]).
    pub fn push(&mut self, key: &str, value: Bson) {
        self.0
            .push((schema_rs::gostr::unescape(key).into_owned(), value));
    }

    /// The first element with this key (Go `Document.Lookup`).
    pub fn get(&self, key: &str) -> Option<&Bson> {
        self.0
            .iter()
            .find(|(k, _)| k.as_slice() == key.as_bytes())
            .map(|(_, v)| v)
    }

    /// The last element with this key (what Go's struct decoding keeps for duplicates).
    pub fn get_last(&self, key: &str) -> Option<&Bson> {
        self.0
            .iter()
            .rev()
            .find(|(k, _)| k.as_slice() == key.as_bytes())
            .map(|(_, v)| v)
    }

    /// Array helper: the values in order.
    pub fn values(&self) -> impl Iterator<Item = &Bson> {
        self.0.iter().map(|(_, v)| v)
    }
}

thread_local! {
    /// Set when [`utf8`] escaped bytes that are not UTF-8 (ADR-018).
    static SAW_GO_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A BSON string as text. Go strings are bytes: text that is not UTF-8 is carried as
/// `schema_rs::gostr` escapes (ADR-018), and the analysis marks its schema
/// ([`take_go_bytes`]). `what` names the value for the callers' documentation.
pub fn utf8(bytes: &[u8], what: &str) -> Result<String> {
    let _ = what;
    let s = schema_rs::gostr::from_go_bytes(bytes);
    if matches!(s, std::borrow::Cow::Owned(_)) {
        SAW_GO_BYTES.with(|c| c.set(true));
    }
    Ok(s.into_owned())
}

/// Whether [`utf8`] escaped Go bytes on this thread since the last call (and clears it).
pub fn take_go_bytes() -> bool {
    SAW_GO_BYTES.with(|c| c.replace(false))
}

/// A document Go's `bsoncore` would not read. The texts are bsoncore's where its shallow
/// `Document.Validate` reports the same fault (`too few bytes to read next component`,
/// `document or array end is missing null byte`); faults it only finds when a value is
/// read get a text naming them.
fn malformed(what: &str) -> Error {
    Error::Go(match what {
        "truncated value"
        | "bad document length"
        | "document longer than its buffer"
        | "bad string length"
        | "unterminated cstring"
        | "unknown element type"
        | "negative binary length" => "too few bytes to read next component".to_string(),
        "document without terminator" | "document length mismatch" => {
            "document or array end is missing null byte".to_string()
        }
        other => format!("invalid BSON: {other}"),
    })
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.buf.len())
            .ok_or_else(|| malformed("truncated value"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn i32(&mut self) -> Result<i32> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i64(&mut self) -> Result<i64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(i64::from_le_bytes(a))
    }

    fn cstring(&mut self) -> Result<Vec<u8>> {
        let rest = &self.buf[self.pos..];
        let n = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| malformed("unterminated cstring"))?;
        let s = rest[..n].to_vec();
        self.pos += n + 1;
        Ok(s)
    }

    /// BSON `string`: int32 length (including the trailing NUL), bytes, NUL.
    fn string(&mut self) -> Result<Vec<u8>> {
        let len = self.i32()?;
        if len < 1 {
            return Err(malformed("bad string length"));
        }
        let b = self.take(len as usize)?;
        // bsoncore's readstring drops the last byte without checking it is NUL.
        let (body, _nul) = b.split_at(b.len() - 1);
        Ok(body.to_vec())
    }

    fn oid(&mut self) -> Result<[u8; 12]> {
        let b = self.take(12)?;
        let mut a = [0u8; 12];
        a.copy_from_slice(b);
        Ok(a)
    }

    fn document(&mut self) -> Result<Document> {
        let start = self.pos;
        let len = self.i32()?;
        if len < 5 {
            return Err(malformed("bad document length"));
        }
        let end = start
            .checked_add(len as usize)
            .filter(|e| *e <= self.buf.len())
            .ok_or_else(|| malformed("document longer than its buffer"))?;
        let mut doc = Document::new();
        loop {
            let t = self.u8()?;
            if t == 0 {
                break;
            }
            let key = self.cstring()?;
            let v = self.value(t)?;
            doc.0.push((key, v));
            if self.pos >= end {
                return Err(malformed("document without terminator"));
            }
        }
        if self.pos != end {
            return Err(malformed("document length mismatch"));
        }
        Ok(doc)
    }

    fn value(&mut self, t: u8) -> Result<Bson> {
        Ok(match t {
            0x01 => {
                let b = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                Bson::Double(f64::from_le_bytes(a))
            }
            0x02 => Bson::String(self.string()?),
            0x03 => Bson::Document(self.document()?),
            0x04 => Bson::Array(self.document()?),
            0x05 => {
                let len = self.i32()?;
                if len < 0 {
                    return Err(malformed("negative binary length"));
                }
                let sub = self.u8()?;
                let data = self.take(len as usize)?.to_vec();
                Bson::Binary(sub, data)
            }
            0x06 => Bson::Undefined,
            0x07 => Bson::ObjectId(self.oid()?),
            // bsoncore's ReadBoolean: true only for 0x01.
            0x08 => Bson::Boolean(self.u8()? == 1),
            0x09 => Bson::DateTime(self.i64()?),
            0x0A => Bson::Null,
            0x0B => {
                let p = self.cstring()?;
                let o = self.cstring()?;
                Bson::Regex(p, o)
            }
            0x0C => {
                let ns = self.string()?;
                Bson::DbPointer(ns, self.oid()?)
            }
            0x0D => Bson::JavaScript(self.string()?),
            0x0E => Bson::Symbol(self.string()?),
            0x0F => {
                let start = self.pos;
                let total = self.i32()?;
                let code = self.string()?;
                let scope = self.document()?;
                if total < 0 || self.pos - start != total as usize {
                    return Err(malformed("code with scope length mismatch"));
                }
                Bson::CodeWithScope(code, scope)
            }
            0x10 => Bson::Int32(self.i32()?),
            0x11 => {
                let i = self.u32()?;
                let t = self.u32()?;
                Bson::Timestamp(t, i)
            }
            0x12 => Bson::Int64(self.i64()?),
            0x13 => {
                let b = self.take(16)?;
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                Bson::Decimal128(a)
            }
            0xFF => Bson::MinKey,
            0x7F => Bson::MaxKey,
            _ => return Err(malformed("unknown element type")),
        })
    }
}

/// Decode one whole BSON document (the buffer must hold exactly the document).
pub fn decode_document(buf: &[u8]) -> Result<Document> {
    let mut r = Reader { buf, pos: 0 };
    let d = r.document()?;
    if r.pos != buf.len() {
        return Err(malformed("trailing bytes after document"));
    }
    Ok(d)
}

/// Decode a document at the start of `buf`; returns it and the bytes it used.
pub fn decode_document_prefix(buf: &[u8]) -> Result<(Document, usize)> {
    let mut r = Reader { buf, pos: 0 };
    let d = r.document()?;
    Ok((d, r.pos))
}

/// bsoncore's `AppendHeader`/`appendCString`: the bytes as given (a NUL inside is written as
/// is, as Go does; the server then reads a different key).
fn push_cstring(out: &mut Vec<u8>, s: &[u8]) -> Result<()> {
    out.extend_from_slice(s);
    out.push(0);
    Ok(())
}

/// Go's `int32(len)` of bsoncore's appenders (wraps as Go's conversion does; no command the
/// driver builds comes near 2 GiB: its values come from the URI and server replies, which
/// are at most 48 MB).
fn len32(n: usize) -> i32 {
    n as i32
}

fn push_string(out: &mut Vec<u8>, s: &[u8]) -> Result<()> {
    out.extend_from_slice(&len32(s.len() + 1).to_le_bytes());
    out.extend_from_slice(s);
    out.push(0);
    Ok(())
}

/// Encode a document.
pub fn encode_document(d: &Document) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_document(&mut out, d)?;
    Ok(out)
}

fn write_document(out: &mut Vec<u8>, d: &Document) -> Result<()> {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0]);
    for (k, v) in &d.0 {
        out.push(type_byte(v));
        push_cstring(out, k)?;
        write_value(out, v)?;
    }
    out.push(0);
    let len = len32(out.len() - start);
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

fn type_byte(v: &Bson) -> u8 {
    match v {
        Bson::Double(_) => 0x01,
        Bson::String(_) => 0x02,
        Bson::Document(_) => 0x03,
        Bson::Array(_) => 0x04,
        Bson::Binary(..) => 0x05,
        Bson::Undefined => 0x06,
        Bson::ObjectId(_) => 0x07,
        Bson::Boolean(_) => 0x08,
        Bson::DateTime(_) => 0x09,
        Bson::Null => 0x0A,
        Bson::Regex(..) => 0x0B,
        Bson::DbPointer(..) => 0x0C,
        Bson::JavaScript(_) => 0x0D,
        Bson::Symbol(_) => 0x0E,
        Bson::CodeWithScope(..) => 0x0F,
        Bson::Int32(_) => 0x10,
        Bson::Timestamp(..) => 0x11,
        Bson::Int64(_) => 0x12,
        Bson::Decimal128(_) => 0x13,
        Bson::MinKey => 0xFF,
        Bson::MaxKey => 0x7F,
    }
}

fn write_value(out: &mut Vec<u8>, v: &Bson) -> Result<()> {
    match v {
        Bson::Double(f) => out.extend_from_slice(&f.to_le_bytes()),
        Bson::String(s) | Bson::JavaScript(s) | Bson::Symbol(s) => push_string(out, s)?,
        Bson::Document(d) | Bson::Array(d) => write_document(out, d)?,
        Bson::Binary(sub, data) => {
            out.extend_from_slice(&len32(data.len()).to_le_bytes());
            out.push(*sub);
            out.extend_from_slice(data);
        }
        Bson::Undefined | Bson::Null | Bson::MinKey | Bson::MaxKey => {}
        Bson::ObjectId(o) => out.extend_from_slice(o),
        Bson::Boolean(b) => out.push(u8::from(*b)),
        Bson::DateTime(i) | Bson::Int64(i) => out.extend_from_slice(&i.to_le_bytes()),
        Bson::Regex(p, o) => {
            push_cstring(out, p)?;
            push_cstring(out, o)?;
        }
        Bson::DbPointer(ns, o) => {
            push_string(out, ns)?;
            out.extend_from_slice(o);
        }
        Bson::CodeWithScope(code, scope) => {
            let start = out.len();
            out.extend_from_slice(&[0, 0, 0, 0]);
            push_string(out, code)?;
            write_document(out, scope)?;
            let len = len32(out.len() - start);
            out[start..start + 4].copy_from_slice(&len.to_le_bytes());
        }
        Bson::Int32(i) => out.extend_from_slice(&i.to_le_bytes()),
        Bson::Timestamp(t, i) => {
            out.extend_from_slice(&i.to_le_bytes());
            out.extend_from_slice(&t.to_le_bytes());
        }
        Bson::Decimal128(b) => out.extend_from_slice(b),
    }
    Ok(())
}

/// The type name `drivers/mongodb` `listFields` gives a value decoded into `bson.D`
/// (`switch value.(type)` with `fmt.Sprintf("%T", value)` as the default).
pub fn go_type_name(v: &Bson) -> &'static str {
    match v {
        Bson::String(_) => "string",
        Bson::Int64(_) => "int64",
        Bson::Document(_) => "document",
        Bson::DateTime(_) => "datetime",
        Bson::Array(_) => "array",
        Bson::ObjectId(_) => "objectId",
        Bson::Double(_) => "float64",
        Bson::Binary(..) => "primitive.Binary",
        Bson::Undefined => "primitive.Undefined",
        Bson::Boolean(_) => "bool",
        Bson::Null => "<nil>",
        Bson::Regex(..) => "primitive.Regex",
        Bson::DbPointer(..) => "primitive.DBPointer",
        Bson::JavaScript(_) => "primitive.JavaScript",
        Bson::Symbol(_) => "primitive.Symbol",
        Bson::CodeWithScope(..) => "primitive.CodeWithScope",
        Bson::Int32(_) => "int32",
        Bson::Timestamp(..) => "primitive.Timestamp",
        Bson::Decimal128(_) => "primitive.Decimal128",
        Bson::MinKey => "primitive.MinKey",
        Bson::MaxKey => "primitive.MaxKey",
    }
}

/// Go `bsoncore.Document.String()` (what `bson.Raw.String()` prints for index keys).
pub fn go_document_string(d: &Document) -> Result<String> {
    let mut s = String::from("{");
    for (i, (k, v)) in d.0.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        // Element.String: the key is written raw, without JSON escaping.
        s.push('"');
        s.push_str(&utf8(k, "an index key name")?);
        s.push_str("\": ");
        s.push_str(&go_value_string(v)?);
    }
    s.push('}');
    Ok(s)
}

fn go_array_string(d: &Document) -> Result<String> {
    let mut s = String::from("[");
    for (i, v) in d.values().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&go_value_string(v)?);
    }
    s.push(']');
    Ok(s)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Go `bsoncore.Value.String()`.
pub fn go_value_string(v: &Bson) -> Result<String> {
    use base64::Engine as _;
    Ok(match v {
        Bson::Double(f) => format!("{{\"$numberDouble\":\"{}\"}}", go_format_double(*f)),
        Bson::String(s) => go_escape_string(s),
        Bson::Document(d) => go_document_string(d)?,
        Bson::Array(d) => go_array_string(d)?,
        Bson::Binary(sub, data) => format!(
            "{{\"$binary\":{{\"base64\":\"{}\",\"subType\":\"{sub:02x}\"}}}}",
            base64::engine::general_purpose::STANDARD.encode(data)
        ),
        Bson::Undefined => "{\"$undefined\":true}".to_string(),
        Bson::ObjectId(o) => format!("{{\"$oid\":\"{}\"}}", hex(o)),
        Bson::Boolean(b) => b.to_string(),
        Bson::DateTime(dt) => format!("{{\"$date\":{{\"$numberLong\":\"{dt}\"}}}}"),
        Bson::Null => "null".to_string(),
        Bson::Regex(p, o) => {
            // sortStringAlphebeticAscending: strings.Split(s, "") (one string per UTF-8
            // sequence, an invalid byte on its own), sort.Strings (byte order), join.
            let mut parts: Vec<&[u8]> = Vec::new();
            let mut rest: &[u8] = o;
            while !rest.is_empty() {
                let n = match std::str::from_utf8(rest) {
                    Ok(v) => v.chars().next().map_or(1, char::len_utf8),
                    Err(e) if e.valid_up_to() > 0 => std::str::from_utf8(&rest[..e.valid_up_to()])
                        .ok()
                        .and_then(|v| v.chars().next())
                        .map_or(1, char::len_utf8),
                    Err(_) => 1,
                };
                parts.push(&rest[..n]);
                rest = &rest[n..];
            }
            parts.sort_unstable();
            format!(
                "{{\"$regularExpression\":{{\"pattern\":{},\"options\":\"{}\"}}}}",
                go_escape_string(p),
                utf8(&parts.concat(), "regex options")?
            )
        }
        Bson::DbPointer(ns, o) => format!(
            "{{\"$dbPointer\":{{\"$ref\":{},\"$id\":{{\"$oid\":\"{}\"}}}}}}",
            go_escape_string(ns),
            hex(o)
        ),
        Bson::JavaScript(js) => format!("{{\"$code\":{}}}", go_escape_string(js)),
        Bson::Symbol(s) => format!("{{\"$symbol\":{}}}", go_escape_string(s)),
        // `{"$code":%s,"$scope":%s}`: the code as raw text (not escaped), the scope with
        // `Document.String()`.
        Bson::CodeWithScope(code, scope) => format!(
            "{{\"$code\":{},\"$scope\":{}}}",
            utf8(code, "code with scope")?,
            go_document_string(scope)?
        ),
        Bson::Int32(i) => format!("{{\"$numberInt\":\"{i}\"}}"),
        Bson::Timestamp(t, i) => format!("{{\"$timestamp\":{{\"t\":{t},\"i\":{i}}}}}"),
        Bson::Int64(i) => format!("{{\"$numberLong\":\"{i}\"}}"),
        Bson::Decimal128(b) => format!("{{\"$numberDecimal\":\"{}\"}}", go_decimal128_string(b)?),
        Bson::MinKey => "{\"$minKey\":1}".to_string(),
        Bson::MaxKey => "{\"$maxKey\":1}".to_string(),
    })
}

/// Go `bsoncore.Document.String()` over raw bytes, faults included: a value that is not a
/// valid document (`bson.Raw` holds whatever bytes the server sent for a field decoded into
/// it) prints as Go prints it (`""` below five bytes, elements read by their declared
/// lengths, `""` for an element it cannot read).
pub fn raw_document_string(d: &[u8]) -> Result<String> {
    utf8(&raw::document(d), "a raw document")
}

/// The BSON bytes of one value (what `bsonrw.Copier` hands a `bson.Raw` field).
pub fn encode_value(v: &Bson) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_value(&mut out, v)?;
    Ok(out)
}

mod raw {
    use super::{Bson, go_value_string};

    /// `readi32` + `ReadLength`: the value, and whether it is usable (4 bytes, not negative).
    fn read_length(s: &[u8]) -> (i32, bool) {
        match s.get(..4) {
            Some(b) => {
                let l = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                (l, l >= 0)
            }
            None => (0, false),
        }
    }

    fn cstring(s: &[u8]) -> Option<(&[u8], &[u8])> {
        let i = s.iter().position(|&b| b == 0)?;
        Some((&s[..i], &s[i + 1..]))
    }

    /// `valueLength`.
    fn value_length(src: &[u8], t: u8) -> Option<i32> {
        let (l, ok) = match t {
            0x03 | 0x04 | 0x0F => read_length(src),
            0x05 => {
                let (l, ok) = read_length(src);
                (l.wrapping_add(5), ok)
            }
            0x08 => (1, true),
            0x0C => {
                let (l, ok) = read_length(src);
                (l.wrapping_add(16), ok)
            }
            0x09 | 0x01 | 0x12 | 0x11 => (8, true),
            0x13 => (16, true),
            0x10 => (4, true),
            0x0D | 0x02 | 0x0E => {
                let (l, ok) = read_length(src);
                (l.wrapping_add(4), ok)
            }
            0x7F | 0xFF | 0x0A | 0x06 => (0, true),
            0x07 => (12, true),
            0x0B => {
                let r = src.iter().position(|&b| b == 0)?;
                let p = src[r + 1..].iter().position(|&b| b == 0)?;
                ((r + 1 + p + 1) as i32, true)
            }
            _ => return None,
        };
        ok.then_some(l)
    }

    /// `ReadElement`: the element and the rest.
    fn read_element(src: &[u8]) -> Option<(&[u8], &[u8])> {
        let t = *src.first()?;
        let idx = src[1..].iter().position(|&b| b == 0)?;
        let length = value_length(src.get(idx + 2..)?, t)?;
        let n = 1 + idx as i64 + 1 + i64::from(length);
        if n < 0 || n > src.len() as i64 {
            return None;
        }
        Some(src.split_at(n as usize))
    }

    /// `readstring`: the bytes before the declared end (the terminator is not checked).
    fn readstring(src: &[u8]) -> Option<(&[u8], &[u8])> {
        let (l, ok) = read_length(src);
        if !ok || src.len() - 4 < l as usize || l == 0 {
            return None;
        }
        let rem = &src[4..];
        Some((&rem[..l as usize - 1], &rem[l as usize..]))
    }

    /// `readLengthBytes` (`ReadDocument`, `ReadArray`).
    fn length_bytes(src: &[u8]) -> Option<&[u8]> {
        let (l, ok) = read_length(src);
        if !ok || l < 4 || src.len() < l as usize {
            return None;
        }
        Some(&src[..l as usize])
    }

    fn fixed<const N: usize>(d: &[u8]) -> Option<[u8; N]> {
        d.get(..N)?.try_into().ok()
    }

    fn scalar(v: Bson) -> Vec<u8> {
        go_value_string(&v)
            .map(|s| schema_rs::gostr::unescape(&s).into_owned())
            .unwrap_or_default()
    }

    /// `Value.String()` of a value of type `t` held in `d`.
    fn value_string(t: u8, d: &[u8]) -> Vec<u8> {
        let v = match t {
            0x01 => fixed::<8>(d).map(|b| Bson::Double(f64::from_le_bytes(b))),
            0x02 => readstring(d).map(|(s, _)| Bson::String(s.to_vec())),
            0x03 => return length_bytes(d).map(document).unwrap_or_default(),
            0x04 => return length_bytes(d).map(array).unwrap_or_default(),
            0x05 => (|| {
                let (mut l, ok) = read_length(d);
                if !ok {
                    return None;
                }
                let sub = *d.get(4)?;
                let mut rem = &d[5..];
                if sub == 0x02 {
                    let (l2, ok) = read_length(rem);
                    if !ok {
                        return None;
                    }
                    l = l2;
                    rem = &rem[4..];
                }
                if (rem.len() as i64) < i64::from(l) {
                    return None;
                }
                Some(Bson::Binary(sub, rem[..l as usize].to_vec()))
            })(),
            0x06 => Some(Bson::Undefined),
            0x07 => fixed::<12>(d).map(Bson::ObjectId),
            0x08 => d.first().map(|&b| Bson::Boolean(b == 1)),
            0x09 => fixed::<8>(d).map(|b| Bson::DateTime(i64::from_le_bytes(b))),
            0x0A => Some(Bson::Null),
            0x0B => (|| {
                let (p, r) = cstring(d)?;
                let (o, _) = cstring(r)?;
                Some(Bson::Regex(p.to_vec(), o.to_vec()))
            })(),
            0x0C => (|| {
                let (ns, r) = readstring(d)?;
                Some(Bson::DbPointer(ns.to_vec(), fixed::<12>(r)?))
            })(),
            0x0D => readstring(d).map(|(s, _)| Bson::JavaScript(s.to_vec())),
            0x0E => readstring(d).map(|(s, _)| Bson::Symbol(s.to_vec())),
            0x0F => {
                // ReadCodeWithScope; printed as `{"$code":<raw code>,"$scope":<scope>}`.
                let (l, ok) = read_length(d);
                if !ok || d.len() < l as usize {
                    return Vec::new();
                }
                let Some((code, r)) = readstring(&d[4..]) else {
                    return Vec::new();
                };
                let Some(scope) = length_bytes(r) else {
                    return Vec::new();
                };
                let mut out = b"{\"$code\":".to_vec();
                out.extend_from_slice(code);
                out.extend_from_slice(b",\"$scope\":");
                out.extend(document(scope));
                out.push(b'}');
                return out;
            }
            0x10 => fixed::<4>(d).map(|b| Bson::Int32(i32::from_le_bytes(b))),
            0x11 => fixed::<8>(d).map(|b| {
                let i = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let t = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                Bson::Timestamp(t, i)
            }),
            0x12 => fixed::<8>(d).map(|b| Bson::Int64(i64::from_le_bytes(b))),
            0x13 => fixed::<16>(d).map(Bson::Decimal128),
            0xFF => Some(Bson::MinKey),
            0x7F => Some(Bson::MaxKey),
            _ => None,
        };
        v.map(scalar).unwrap_or_default()
    }

    /// `Element.String()`.
    fn element_string(e: &[u8]) -> Vec<u8> {
        let Some(&t) = e.first() else {
            return Vec::new();
        };
        let Some(idx) = e[1..].iter().position(|&b| b == 0) else {
            return Vec::new();
        };
        let (key, val) = (&e[1..idx + 1], &e[idx + 2..]);
        let Some(l) = value_length(val, t) else {
            return Vec::new();
        };
        if l as usize > val.len() || l < 0 {
            return Vec::new();
        }
        let mut out = vec![b'"'];
        out.extend_from_slice(key);
        out.extend_from_slice(b"\": ");
        out.extend(value_string(t, &val[..l as usize]));
        out
    }

    /// `Document.String()`.
    pub fn document(d: &[u8]) -> Vec<u8> {
        if d.len() < 5 {
            return Vec::new();
        }
        let (length, _) = read_length(d);
        let mut length = i64::from(length) - 4;
        let mut rem = &d[4..];
        let mut out = vec![b'{'];
        let mut first = true;
        while length > 1 {
            if !first {
                out.push(b',');
            }
            let Some((elem, r)) = read_element(rem) else {
                return Vec::new();
            };
            length -= elem.len() as i64;
            rem = r;
            out.extend(element_string(elem));
            first = false;
        }
        out.push(b'}');
        out
    }

    /// `Array.String()`: element values only, and the length must end exactly.
    fn array(a: &[u8]) -> Vec<u8> {
        if a.len() < 5 {
            return Vec::new();
        }
        let (length, _) = read_length(a);
        let mut length = i64::from(length) - 4;
        let mut rem = &a[4..];
        let mut out = vec![b'['];
        while length > 1 {
            let Some((elem, r)) = read_element(rem) else {
                return Vec::new();
            };
            length -= elem.len() as i64;
            rem = r;
            // Element.Value(): an element whose value cannot be read is an empty Value.
            let t = elem[0];
            let idx = elem[1..].iter().position(|&b| b == 0).unwrap_or(0);
            out.extend(value_string(t, &elem[idx + 2..]));
            if length > 1 {
                out.push(b',');
            }
        }
        if length != 1 {
            return Vec::new();
        }
        out.push(b']');
        out
    }
}

/// Go `primitive.Decimal128.String()` (the BSON bytes are little-endian: low word first).
pub fn go_decimal128_string(b: &[u8; 16]) -> Result<String> {
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&b[..8]);
    hi.copy_from_slice(&b[8..]);
    let h = u64::from_le_bytes(hi);
    let l = u64::from_le_bytes(lo);
    let pos_sign = usize::from(h >> 63 & 1 == 0);
    match h >> 58 & 0x1F {
        0x1F => return Ok("NaN".to_string()),
        0x1E => return Ok("-Infinity"[pos_sign..].to_string()),
        _ => {}
    }
    let (mut exp, mut sig): (i64, u128);
    if h >> 61 & 3 == 3 {
        exp = (h >> 47 & ((1 << 14) - 1)) as i64;
        sig = 0;
    } else {
        exp = (h >> 49 & ((1 << 14) - 1)) as i64;
        sig = u128::from(h & ((1 << 49) - 1)) << 64 | u128::from(l);
    }
    exp -= 6176; // MinDecimal128Exp
    if sig == 0 && exp == 0 {
        return Ok("-0"[pos_sign..].to_string());
    }
    // Unreachable: at most 45 digits and one '.' are written from the end of the 48-byte
    // buffer (Go's own bound), so every index stays in range.
    let bad = || Error::Go("internal error: Decimal128 formatting out of range".to_string());
    const N: i64 = 48;
    let mut repr = [0u8; 48];
    let mut last: i64 = N;
    let mut i: i64 = N;
    let mut dot: i64 = N + exp;
    let set = |repr: &mut [u8; 48], at: i64, c: u8| -> Result<()> {
        *usize::try_from(at)
            .ok()
            .and_then(|a| repr.get_mut(a))
            .ok_or_else(bad)? = c;
        Ok(())
    };
    'outer: for _ in 0..5 {
        let mut rem = (sig % 1_000_000_000) as u32;
        sig /= 1_000_000_000;
        for _ in 0..9 {
            if i < N && (dot == i || sig == 0 && rem > 0 && rem < 10 && (dot < i - 6 || exp > 0)) {
                exp += N - i;
                i -= 1;
                set(&mut repr, i, b'.')?;
                last = i - 1;
                dot = N;
            }
            let c = b'0' + (rem % 10) as u8;
            rem /= 10;
            i -= 1;
            set(&mut repr, i, c)?;
            if sig == 0 && rem == 0 && i == N - 1 && (dot < i - 5 || exp > 0) {
                last = i;
                break 'outer;
            }
            if c != b'0' {
                last = i;
            }
            if dot > i && sig == 0 && rem == 0 {
                break 'outer;
            }
        }
    }
    set(&mut repr, last - 1, b'-')?;
    last -= 1;
    let start = usize::try_from(last).map_err(|_| bad())? + pos_sign;
    let body = std::str::from_utf8(repr.get(start..).ok_or_else(bad)?)
        .map_err(|_| bad())?
        .to_string();
    Ok(match exp {
        e if e > 0 => format!("{body}E+{e}"),
        e if e < 0 => format!("{body}E{e}"),
        _ => body,
    })
}

/// Go `bsoncore` `formatDouble`: `strconv.FormatFloat(f, 'G', -1, 64)`, plus ".0" when the
/// result has no '.' (so `1e+21` becomes `1E+21.0`).
pub fn go_format_double(f: f64) -> String {
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if f.is_nan() {
        return "NaN".to_string();
    }
    let mut s = go_format_g_upper(f);
    if !s.contains('.') {
        s.push_str(".0");
    }
    s
}

/// `strconv.FormatFloat(f, 'G', -1, 64)` for a finite `f`.
fn go_format_g_upper(f: f64) -> String {
    let mut out = String::new();
    if f.is_sign_negative() {
        out.push('-');
    }
    let a = f.abs();
    if a == 0.0 {
        out.push('0');
        return out;
    }
    // Shortest round-trip digits: "d.ddddde<exp>" (Rust's LowerExp is shortest round-trip).
    let e = format!("{a:e}");
    let (mant, exp) = e.split_once('e').unwrap_or((e.as_str(), "0"));
    let digits: Vec<u8> = mant.bytes().filter(|c| *c != b'.').collect();
    let x: i64 = exp.parse().unwrap_or(0);
    let nd = digits.len() as i64;
    // %G with shortest precision: exponent form when x < -4 || x >= 6 (eprec = 6).
    if !(-4..6).contains(&x) {
        out.push(char::from(digits[0]));
        if nd > 1 {
            out.push('.');
            out.extend(digits[1..].iter().map(|b| char::from(*b)));
        }
        out.push('E');
        out.push(if x < 0 { '-' } else { '+' });
        let ax = x.unsigned_abs();
        if ax < 10 {
            out.push('0');
        }
        out.push_str(&ax.to_string());
    } else {
        let dp = x + 1; // digits before the decimal point
        if dp <= 0 {
            out.push('0');
        } else {
            for i in 0..dp {
                out.push(digits.get(i as usize).map_or('0', |b| char::from(*b)));
            }
        }
        if nd > dp {
            out.push('.');
            for i in dp..nd {
                if i < 0 {
                    out.push('0');
                } else {
                    out.push(char::from(digits[i as usize]));
                }
            }
        }
    }
    out
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Go `bsoncore` `escapeString` (encoding/json's string escaping with HTML escaping on).
pub fn go_escape_string(s: &[u8]) -> String {
    let mut buf = String::from("\"");
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            let safe = b >= 0x20 && b != b'"' && b != b'\\' && b != b'<' && b != b'>' && b != b'&';
            if safe {
                buf.push(char::from(b));
            } else {
                match b {
                    b'\\' | b'"' => {
                        buf.push('\\');
                        buf.push(char::from(b));
                    }
                    b'\n' => buf.push_str("\\n"),
                    b'\r' => buf.push_str("\\r"),
                    b'\t' => buf.push_str("\\t"),
                    0x08 => buf.push_str("\\b"),
                    0x0c => buf.push_str("\\f"),
                    _ => {
                        buf.push_str("\\u00");
                        buf.push(char::from(HEX[usize::from(b >> 4)]));
                        buf.push(char::from(HEX[usize::from(b & 0xF)]));
                    }
                }
            }
            i += 1;
            continue;
        }
        match decode_rune(&s[i..]) {
            None => {
                buf.push_str("\\ufffd");
                i += 1;
            }
            Some((c, size)) => {
                if c == '\u{2028}' || c == '\u{2029}' {
                    buf.push_str("\\u202");
                    buf.push(char::from(HEX[(c as usize) & 0xF]));
                } else {
                    buf.push(c);
                }
                i += size;
            }
        }
    }
    buf.push('"');
    buf
}

/// Go `utf8.DecodeRuneInString` for a non-ASCII lead byte: the rune and its size, or `None`
/// for an invalid encoding (Go returns `RuneError, 1`).
fn decode_rune(s: &[u8]) -> Option<(char, usize)> {
    let n = match s[0] {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let chunk = s.get(..n)?;
    let st = std::str::from_utf8(chunk).ok()?;
    st.chars().next().map(|c| (c, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_double_like_go() {
        // Checked against Go strconv.FormatFloat(f, 'G', -1, 64), + ".0" without a '.'.
        let cases: &[(f64, &str)] = &[
            (1.0, "1.0"),
            (-1.0, "-1.0"),
            (2.5, "2.5"),
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1e21, "1E+21.0"),
            (123456.0, "123456.0"),
            (1234567.0, "1.234567E+06"),
            (0.0001, "0.0001"),
            (0.00001, "1E-05.0"),
            (0.000123, "0.000123"),
            (1.5e-7, "1.5E-07"),
            (1e100, "1E+100.0"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
            (f64::NAN, "NaN"),
            (100000.0, "100000.0"),
            (1000000.0, "1E+06.0"),
            (0.1, "0.1"),
            (12.75, "12.75"),
        ];
        for (f, want) in cases {
            assert_eq!(go_format_double(*f), *want, "{f}");
        }
    }

    fn dec(h: u64, l: u64) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&l.to_le_bytes());
        b[8..].copy_from_slice(&h.to_le_bytes());
        b
    }

    #[test]
    fn decimal128_like_go() {
        // Checked against Go primitive.NewDecimal128(h, l).String() (mongo-driver v1.17.10).
        let e = |exp: i64| ((exp + 6176) as u64) << 49;
        let cases: &[([u8; 16], &str)] = &[
            (dec(e(0), 1), "1"),
            (dec(1 << 63 | e(0), 1), "-1"),
            (dec(e(-1), 15), "1.5"),
            (dec(e(0), 0), "0"),
            (dec(1 << 63 | e(0), 0), "-0"),
            (dec(e(-3), 1234), "1.234"),
            (dec(e(3), 1), "1E+3"),
            (dec(e(-8), 123), "0.00000123"),
            (dec(e(-10), 123), "1.23E-8"),
            (dec(e(2), 0), "0E+2"),
            (dec(e(-2), 0), "0.00"),
            (dec(0x1F << 58, 0), "NaN"),
            (dec(0x1E << 58, 0), "Infinity"),
            (dec(0x3E << 58, 0), "-Infinity"),
            (dec(e(0), u64::MAX), "18446744073709551615"),
        ];
        for (b, want) in cases {
            assert_eq!(go_decimal128_string(b).unwrap(), *want);
        }
    }

    #[test]
    fn escape_like_go() {
        assert_eq!(go_escape_string(b"text"), "\"text\"");
        assert_eq!(
            go_escape_string("a\"b\\c<>&\n\r\t\u{8}\u{c}\u{1}\u{7f}".as_bytes()),
            "\"a\\\"b\\\\c\\u003c\\u003e\\u0026\\n\\r\\t\\b\\f\\u0001\u{7f}\""
        );
        assert_eq!(
            go_escape_string("x\u{2028}y\u{2029}é😀".as_bytes()),
            "\"x\\u2028y\\u2029é😀\""
        );
        assert_eq!(go_escape_string(&[b'a', 0xff, b'b']), "\"a\\ufffdb\"");
        assert_eq!(go_escape_string(&[0xe2, 0x82]), "\"\\ufffd\\ufffd\"");
    }

    #[test]
    fn document_string_like_go() {
        let d = Document::new()
            .with("_fts", Bson::String(b"text".to_vec()))
            .with("_ftsx", Bson::Int32(1));
        assert_eq!(
            go_document_string(&d).unwrap(),
            "{\"_fts\": \"text\",\"_ftsx\": {\"$numberInt\":\"1\"}}"
        );
        let d = Document::new()
            .with("q\"k", Bson::Int64(-1))
            .with(
                "arr",
                Bson::Array(
                    Document::new()
                        .with("0", Bson::Boolean(true))
                        .with("1", Bson::Null),
                ),
            )
            .with("re", Bson::Regex(b"a\"b".to_vec(), b"mi".to_vec()))
            .with("d", Bson::DateTime(-5))
            .with("ts", Bson::Timestamp(1, 2))
            .with("bin", Bson::Binary(4, vec![1, 2, 3]))
            .with("e", Bson::Document(Document::new()));
        assert_eq!(
            go_document_string(&d).unwrap(),
            "{\"q\"k\": {\"$numberLong\":\"-1\"},\"arr\": [true,null],\
             \"re\": {\"$regularExpression\":{\"pattern\":\"a\\\"b\",\"options\":\"im\"}},\
             \"d\": {\"$date\":{\"$numberLong\":\"-5\"}},\"ts\": {\"$timestamp\":{\"t\":1,\"i\":2}},\
             \"bin\": {\"$binary\":{\"base64\":\"AQID\",\"subType\":\"04\"}},\"e\": {}}"
        );
    }

    #[test]
    fn roundtrip_every_type() {
        let d = Document::new()
            .with("dbl", Bson::Double(1.5))
            .with("str", Bson::String(b"s".to_vec()))
            .with(
                "doc",
                Bson::Document(Document::new().with("a", Bson::Int32(1))),
            )
            .with(
                "arr",
                Bson::Array(Document::new().with("0", Bson::Int32(1))),
            )
            .with("bin", Bson::Binary(0, vec![1, 2]))
            .with("undef", Bson::Undefined)
            .with("oid", Bson::ObjectId([7; 12]))
            .with("bool", Bson::Boolean(true))
            .with("date", Bson::DateTime(0))
            .with("nul", Bson::Null)
            .with("re", Bson::Regex(b"a".to_vec(), b"i".to_vec()))
            .with("dbptr", Bson::DbPointer(b"ns".to_vec(), [1; 12]))
            .with("code", Bson::JavaScript(b"f".to_vec()))
            .with("sym", Bson::Symbol(b"s".to_vec()))
            .with(
                "cws",
                Bson::CodeWithScope(b"c".to_vec(), Document::new().with("x", Bson::Int32(1))),
            )
            .with("i32", Bson::Int32(7))
            .with("ts", Bson::Timestamp(1, 2))
            .with("i64", Bson::Int64(8))
            .with("dec", Bson::Decimal128([3; 16]))
            .with("min", Bson::MinKey)
            .with("max", Bson::MaxKey);
        let bytes = encode_document(&d).unwrap();
        assert_eq!(decode_document(&bytes).unwrap(), d);
        // Truncations never panic.
        for n in 0..bytes.len() {
            assert!(decode_document(&bytes[..n]).is_err());
        }
    }
}

/// `bsontype.Type.String()` of a value.
pub fn type_name(v: &Bson) -> &'static str {
    match v {
        Bson::Double(_) => "double",
        Bson::String(_) => "string",
        Bson::Document(_) => "embedded document",
        Bson::Array(_) => "array",
        Bson::Binary(..) => "binary",
        Bson::Undefined => "undefined",
        Bson::ObjectId(_) => "objectID",
        Bson::Boolean(_) => "boolean",
        Bson::DateTime(_) => "UTC datetime",
        Bson::Null => "null",
        Bson::Regex(..) => "regex",
        Bson::DbPointer(..) => "dbPointer",
        Bson::JavaScript(_) => "javascript",
        Bson::Symbol(_) => "symbol",
        Bson::CodeWithScope(..) => "code with scope",
        Bson::Int32(_) => "32-bit integer",
        Bson::Timestamp(..) => "timestamp",
        Bson::Int64(_) => "64-bit integer",
        Bson::Decimal128(_) => "128-bit decimal",
        Bson::MinKey => "min key",
        Bson::MaxKey => "max key",
    }
}

/// `bsontype.Type.String()` of an absent value (`Type(0)`).
pub const INVALID_TYPE: &str = "invalid";

/// `bsoncore.Value.AsInt64OK`: int32, int64 and double (converted as Go's `int64(f)` does on
/// amd64: NaN and out-of-range values become math.MinInt64).
pub fn as_int64_ok(v: &Bson) -> Option<i64> {
    match v {
        Bson::Int32(i) => Some(i64::from(*i)),
        Bson::Int64(i) => Some(*i),
        Bson::Double(f) => Some(go_f64_to_i64(*f)),
        _ => None,
    }
}

/// Go's `int64(f)` on amd64 (CVTTSD2SQ): truncation, the "integer indefinite" value for NaN
/// and out-of-range inputs.
pub fn go_f64_to_i64(f: f64) -> i64 {
    if f.is_nan() || !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f) {
        i64::MIN
    } else {
        f as i64
    }
}

/// `fmt` `%v` of a float64 (`strconv.FormatFloat(f, 'g', -1, 64)`).
pub fn go_format_g(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    go_format_g_upper(f).replace('E', "e")
}

/// The default registry's decoders (`bson.Unmarshal` into Go struct fields), as probed
/// against mongo-go-driver v1.17.10: the value, or the error text after
/// `error decoding key <k>: `.
pub mod godecode {
    use super::{Bson, go_format_g, type_name};

    fn cannot(v: &Bson, into: &str) -> String {
        format!("cannot decode {} into {into}", type_name(v))
    }

    /// A `string` field: string, symbol, binary subtype 0/2, ObjectID (hex), null/undefined
    /// (empty).
    pub fn string(v: &Bson) -> Result<Vec<u8>, String> {
        match v {
            Bson::String(s) | Bson::Symbol(s) => Ok(s.clone()),
            Bson::Binary(0 | 2, d) => Ok(d.clone()),
            Bson::Binary(st, _) => Err(format!(
                "only binary values with subtype 0x00 or 0x02 can be decoded into string, but got subtype {st}"
            )),
            Bson::ObjectId(o) => Ok(super::hex(o).into_bytes()),
            Bson::Null | Bson::Undefined => Ok(Vec::new()),
            _ => Err(cannot(v, "a string type")),
        }
    }

    /// A `[]byte` field: string, symbol, binary subtype 0/2, null/undefined (nil).
    pub fn bytes(v: &Bson) -> Result<Vec<u8>, String> {
        match v {
            Bson::String(s) | Bson::Symbol(s) => Ok(s.clone()),
            Bson::Binary(0 | 2, d) => Ok(d.clone()),
            Bson::Binary(st, _) => Err(format!(
                "only binary values with subtype 0x00 or 0x02 can be decoded into []byte, but got subtype {st}"
            )),
            Bson::Null | Bson::Undefined => Ok(Vec::new()),
            _ => Err(cannot(v, "a []byte")),
        }
    }

    /// An `int` / `int64` field (64 bits).
    pub fn int64(v: &Bson) -> Result<i64, String> {
        match v {
            Bson::Int32(i) => Ok(i64::from(*i)),
            Bson::Int64(i) => Ok(*i),
            Bson::Double(f) => {
                if f.is_nan() || f.fract() != 0.0 {
                    return Err("float64 can only be truncated to a lower precision type when truncation is enabled".into());
                }
                if *f > i64::MAX as f64 || *f < i64::MIN as f64 {
                    return Err(format!("{} overflows int64", go_format_g(*f)));
                }
                Ok(super::go_f64_to_i64(*f))
            }
            Bson::Boolean(b) => Ok(i64::from(*b)),
            Bson::Null | Bson::Undefined => Ok(0),
            _ => Err(cannot(v, "an integer type")),
        }
    }

    /// An `int32` field.
    pub fn int32(v: &Bson) -> Result<i32, String> {
        let i = int64(v)?;
        i32::try_from(i).map_err(|_| format!("{i} overflows int32"))
    }

    /// A `bool` field (numbers compare with zero; null/undefined are false).
    pub fn boolean(v: &Bson) -> Result<bool, String> {
        Ok(opt_bool(v)?.unwrap_or(false))
    }

    /// A `*bool` field: nil for null/undefined.
    pub fn opt_bool(v: &Bson) -> Result<Option<bool>, String> {
        match v {
            Bson::Boolean(b) => Ok(Some(*b)),
            Bson::Int32(i) => Ok(Some(*i != 0)),
            Bson::Int64(i) => Ok(Some(*i != 0)),
            Bson::Double(f) => Ok(Some(*f != 0.0)),
            Bson::Null | Bson::Undefined => Ok(None),
            _ => Err(cannot(v, "a boolean")),
        }
    }

    /// The text of a struct decoding failure (`DecodeError`).
    pub fn key_error(key: &str, e: &str) -> String {
        format!("error decoding key {key}: {e}")
    }
}
