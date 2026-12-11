//! A minimal Arrow IPC writer for the mock server (Schema and RecordBatch messages for
//! Utf8, Int32, Int64, Bool, Null and List<Utf8> columns), with a hand-written
//! flatbuffers layout (vtable before table, children after their parent).

pub enum Fv {
    U8(u8),
    Bool(bool),
    I16(i16),
    I32(i32),
    I64(i64),
    Ref(Obj),
}

pub enum Obj {
    Table(Vec<(usize, Fv)>),
    Str(String),
    Tables(Vec<Obj>),
    /// Inline structs of `elem` bytes each.
    Structs(Vec<u8>, usize),
}

struct W {
    b: Vec<u8>,
}

impl W {
    fn align(&mut self, n: usize) {
        while !self.b.len().is_multiple_of(n) {
            self.b.push(0);
        }
    }

    fn patch(&mut self, at: usize, target: usize) {
        let off = (target - at) as u32;
        self.b[at..at + 4].copy_from_slice(&off.to_le_bytes());
    }

    fn write(&mut self, o: &Obj) -> usize {
        match o {
            Obj::Str(s) => {
                self.align(4);
                let p = self.b.len();
                self.b.extend_from_slice(&(s.len() as u32).to_le_bytes());
                self.b.extend_from_slice(s.as_bytes());
                self.b.push(0);
                p
            }
            Obj::Structs(bytes, elem) => {
                // elements 8-aligned: length at 8k+4.
                self.align(4);
                if !(self.b.len() + 4).is_multiple_of(8) {
                    self.b.extend_from_slice(&[0; 4]);
                }
                let p = self.b.len();
                self.b
                    .extend_from_slice(&((bytes.len() / elem) as u32).to_le_bytes());
                self.b.extend_from_slice(bytes);
                p
            }
            Obj::Tables(items) => {
                self.align(4);
                let p = self.b.len();
                self.b
                    .extend_from_slice(&(items.len() as u32).to_le_bytes());
                let slots: Vec<usize> = items
                    .iter()
                    .map(|_| {
                        let s = self.b.len();
                        self.b.extend_from_slice(&[0; 4]);
                        s
                    })
                    .collect();
                for (it, s) in items.iter().zip(slots) {
                    let t = self.write(it);
                    self.patch(s, t);
                }
                p
            }
            Obj::Table(fields) => {
                let nslots = fields.iter().map(|(s, _)| s + 1).max().unwrap_or(0);
                // Layout the table body: soffset then fields, each aligned to its size.
                let mut layout: Vec<(usize, usize)> = Vec::new(); // (slot, offset in table)
                let mut off = 4usize;
                for (slot, v) in fields {
                    let sz = match v {
                        Fv::U8(_) | Fv::Bool(_) => 1,
                        Fv::I16(_) => 2,
                        Fv::I32(_) | Fv::Ref(_) => 4,
                        Fv::I64(_) => 8,
                    };
                    while !off.is_multiple_of(sz) {
                        off += 1;
                    }
                    layout.push((*slot, off));
                    off += sz;
                }
                let tsize = off;
                // vtable
                self.align(2);
                let vt = self.b.len();
                let vtsize = 4 + 2 * nslots;
                self.b.extend_from_slice(&(vtsize as u16).to_le_bytes());
                self.b.extend_from_slice(&(tsize as u16).to_le_bytes());
                for s in 0..nslots {
                    let o = layout
                        .iter()
                        .find(|(sl, _)| *sl == s)
                        .map(|(_, o)| *o)
                        .unwrap_or(0);
                    self.b.extend_from_slice(&(o as u16).to_le_bytes());
                }
                self.align(8);
                let t = self.b.len();
                self.b.extend_from_slice(&((t - vt) as i32).to_le_bytes());
                self.b.resize(t + tsize, 0);
                let mut refs = Vec::new();
                for ((_, v), (_, o)) in fields.iter().zip(&layout) {
                    let at = t + o;
                    match v {
                        Fv::U8(x) => self.b[at] = *x,
                        Fv::Bool(x) => self.b[at] = u8::from(*x),
                        Fv::I16(x) => self.b[at..at + 2].copy_from_slice(&x.to_le_bytes()),
                        Fv::I32(x) => self.b[at..at + 4].copy_from_slice(&x.to_le_bytes()),
                        Fv::I64(x) => self.b[at..at + 8].copy_from_slice(&x.to_le_bytes()),
                        Fv::Ref(o) => refs.push((at, o)),
                    }
                }
                for (at, o) in refs {
                    let p = self.write(o);
                    self.patch(at, p);
                }
                t
            }
        }
    }
}

/// Serialize a flatbuffer whose root is `root`.
pub fn finish(root: &Obj) -> Vec<u8> {
    let mut w = W { b: vec![0; 8] };
    let p = w.write(root);
    w.patch(0, p);
    w.align(8);
    w.b
}

/// Column types the generator writes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ty {
    /// An unsigned 32-bit integer (arrow-go's scanner does not handle it).
    U32,
    Utf8,
    I32,
    I64,
    Bool,
    Null,
    ListUtf8,
}

pub enum Cell {
    Null,
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<Option<String>>),
}

fn type_obj(t: Ty) -> (u8, Obj) {
    match t {
        Ty::Utf8 => (5, Obj::Table(vec![])),
        Ty::U32 => (2, Obj::Table(vec![(0, Fv::I32(32)), (1, Fv::Bool(false))])),
        Ty::I32 => (2, Obj::Table(vec![(0, Fv::I32(32)), (1, Fv::Bool(true))])),
        Ty::I64 => (2, Obj::Table(vec![(0, Fv::I32(64)), (1, Fv::Bool(true))])),
        Ty::Bool => (6, Obj::Table(vec![])),
        Ty::Null => (1, Obj::Table(vec![])),
        Ty::ListUtf8 => (12, Obj::Table(vec![])),
    }
}

fn field(name: &str, t: Ty) -> Obj {
    let (tt, tobj) = type_obj(t);
    let mut f = vec![
        (0, Fv::Ref(Obj::Str(name.to_string()))),
        (1, Fv::Bool(true)),
        (2, Fv::U8(tt)),
        (3, Fv::Ref(tobj)),
    ];
    if t == Ty::ListUtf8 {
        f.push((5, Fv::Ref(Obj::Tables(vec![field("element", Ty::Utf8)]))));
    } else {
        f.push((5, Fv::Ref(Obj::Tables(vec![]))));
    }
    Obj::Table(f)
}

fn message(header_type: u8, header: Obj, body_len: i64) -> Vec<u8> {
    let fb = finish(&Obj::Table(vec![
        (0, Fv::I16(4)),
        (1, Fv::U8(header_type)),
        (2, Fv::Ref(header)),
        (3, Fv::I64(body_len)),
    ]));
    let mut out = Vec::new();
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(fb.len() as u32).to_le_bytes());
    out.extend_from_slice(&fb);
    out
}

/// A stream whose one column is `levels` nested lists of int32 (each element named "c"),
/// and, with `batch`, one empty record batch (every buffer the same 8 zero bytes).
#[allow(dead_code)]
pub fn deep_list_stream(levels: usize, batch: bool) -> Vec<u8> {
    let mut f = Obj::Table(vec![
        (0, Fv::Ref(Obj::Str("c".into()))),
        (1, Fv::Bool(true)),
        (2, Fv::U8(2)),
        (
            3,
            Fv::Ref(Obj::Table(vec![(0, Fv::I32(32)), (1, Fv::Bool(true))])),
        ),
        (5, Fv::Ref(Obj::Tables(vec![]))),
    ]);
    for _ in 0..levels {
        f = Obj::Table(vec![
            (0, Fv::Ref(Obj::Str("c".into()))),
            (1, Fv::Bool(true)),
            (2, Fv::U8(12)),
            (3, Fv::Ref(Obj::Table(vec![]))),
            (5, Fv::Ref(Obj::Tables(vec![f]))),
        ]);
    }
    let mut out = message(
        1,
        Obj::Table(vec![(0, Fv::I16(0)), (1, Fv::Ref(Obj::Tables(vec![f])))]),
        0,
    );
    if batch {
        let nodes = vec![0u8; 16 * (levels + 1)];
        let mut bufs = Vec::new();
        for _ in 0..2 * (levels + 1) {
            bufs.extend_from_slice(&0i64.to_le_bytes());
            bufs.extend_from_slice(&8i64.to_le_bytes());
        }
        let header = Obj::Table(vec![
            (0, Fv::I64(0)),
            (1, Fv::Ref(Obj::Structs(nodes, 16))),
            (2, Fv::Ref(Obj::Structs(bufs, 16))),
        ]);
        out.extend(message(3, header, 8));
        out.extend_from_slice(&[0u8; 8]);
    }
    out
}

/// The schema message (no end-of-stream marker), as Databricks sends `arrowSchema`.
pub fn schema_message(cols: &[(String, Ty)]) -> Vec<u8> {
    let fields = cols.iter().map(|(n, t)| field(n, *t)).collect();
    message(
        1,
        Obj::Table(vec![(0, Fv::I16(0)), (1, Fv::Ref(Obj::Tables(fields)))]),
        0,
    )
}

thread_local! {
    /// Compress with ZSTD instead of LZ4_FRAME (`batch_message_with(.., Some(true))`).
    pub static ZSTD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Body {
    bytes: Vec<u8>,
    buffers: Vec<u8>,
    nodes: Vec<u8>,
    /// LZ4_FRAME body compression: each non-empty buffer is its length and an LZ4
    /// frame (`Some(true)`), or length -1 and the plain bytes (`Some(false)`).
    lz4: Option<bool>,
}

impl Body {
    fn buffer(&mut self, data: &[u8]) {
        let off = self.bytes.len() as i64;
        let enc;
        let data: &[u8] = match self.lz4 {
            Some(_) if data.is_empty() => data,
            Some(true) if ZSTD.with(std::cell::Cell::get) => {
                let mut v = (data.len() as i64).to_le_bytes().to_vec();
                v.extend(ruzstd::encoding::compress_to_vec(
                    data,
                    ruzstd::encoding::CompressionLevel::Fastest,
                ));
                enc = v;
                &enc
            }
            Some(true) => {
                let mut e = lz4_flex::frame::FrameEncoder::new(Vec::new());
                std::io::Write::write_all(&mut e, data).expect("lz4");
                let mut v = (data.len() as i64).to_le_bytes().to_vec();
                v.extend(e.finish().expect("lz4"));
                enc = v;
                &enc
            }
            Some(false) => {
                let mut v = (-1i64).to_le_bytes().to_vec();
                v.extend_from_slice(data);
                enc = v;
                &enc
            }
            None => data,
        };
        self.bytes.extend_from_slice(data);
        while !self.bytes.len().is_multiple_of(8) {
            self.bytes.push(0);
        }
        self.buffers.extend_from_slice(&off.to_le_bytes());
        self.buffers
            .extend_from_slice(&(data.len() as i64).to_le_bytes());
    }
    fn node(&mut self, len: usize, nulls: usize) {
        self.nodes.extend_from_slice(&(len as i64).to_le_bytes());
        self.nodes.extend_from_slice(&(nulls as i64).to_le_bytes());
    }
}

fn bitmap(bits: &[bool]) -> Vec<u8> {
    let mut v = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            v[i / 8] |= 1 << (i % 8);
        }
    }
    v
}

fn utf8_buffers(body: &mut Body, vals: &[Option<String>]) {
    let valid: Vec<bool> = vals.iter().map(Option::is_some).collect();
    let nulls = valid.iter().filter(|v| !**v).count();
    body.node(vals.len(), nulls);
    if nulls == 0 {
        body.buffer(&[]);
    } else {
        body.buffer(&bitmap(&valid));
    }
    let mut offs = vec![0i32];
    let mut data = Vec::new();
    for v in vals {
        if let Some(s) = v {
            data.extend_from_slice(s.as_bytes());
        }
        offs.push(data.len() as i32);
    }
    let ob: Vec<u8> = offs.iter().flat_map(|o| o.to_le_bytes()).collect();
    body.buffer(&ob);
    body.buffer(&data);
}

/// One record batch message with `rows`.
pub fn batch_message(cols: &[(String, Ty)], rows: &[Vec<Cell>]) -> Vec<u8> {
    batch_message_with(cols, rows, None)
}

/// A record batch message, optionally with LZ4_FRAME body compression.
pub fn batch_message_with(cols: &[(String, Ty)], rows: &[Vec<Cell>], lz4: Option<bool>) -> Vec<u8> {
    let mut body = Body {
        bytes: Vec::new(),
        buffers: Vec::new(),
        nodes: Vec::new(),
        lz4,
    };
    for (ci, (_, t)) in cols.iter().enumerate() {
        let cells: Vec<&Cell> = rows.iter().map(|r| &r[ci]).collect();
        match t {
            Ty::Utf8 => {
                let vals: Vec<Option<String>> = cells
                    .iter()
                    .map(|c| match c {
                        Cell::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect();
                utf8_buffers(&mut body, &vals);
            }
            Ty::I32 | Ty::I64 | Ty::Bool | Ty::U32 => {
                let valid: Vec<bool> = cells.iter().map(|c| !matches!(c, Cell::Null)).collect();
                let nulls = valid.iter().filter(|v| !**v).count();
                body.node(cells.len(), nulls);
                if nulls == 0 {
                    body.buffer(&[]);
                } else {
                    body.buffer(&bitmap(&valid));
                }
                let data: Vec<u8> = match t {
                    Ty::I32 | Ty::U32 => cells
                        .iter()
                        .flat_map(|c| match c {
                            Cell::Int(i) => (*i as i32).to_le_bytes(),
                            _ => 0i32.to_le_bytes(),
                        })
                        .collect(),
                    Ty::I64 => cells
                        .iter()
                        .flat_map(|c| match c {
                            Cell::Int(i) => i.to_le_bytes(),
                            _ => 0i64.to_le_bytes(),
                        })
                        .collect(),
                    _ => bitmap(
                        &cells
                            .iter()
                            .map(|c| matches!(c, Cell::Bool(true)))
                            .collect::<Vec<_>>(),
                    ),
                };
                body.buffer(&data);
            }
            Ty::Null => {
                body.node(cells.len(), cells.len());
            }
            Ty::ListUtf8 => {
                let valid: Vec<bool> = cells.iter().map(|c| matches!(c, Cell::List(_))).collect();
                let nulls = valid.iter().filter(|v| !**v).count();
                body.node(cells.len(), nulls);
                if nulls == 0 {
                    body.buffer(&[]);
                } else {
                    body.buffer(&bitmap(&valid));
                }
                let mut offs = vec![0i32];
                let mut elems: Vec<Option<String>> = Vec::new();
                for c in &cells {
                    if let Cell::List(items) = c {
                        elems.extend(items.iter().cloned());
                    }
                    offs.push(elems.len() as i32);
                }
                let ob: Vec<u8> = offs.iter().flat_map(|o| o.to_le_bytes()).collect();
                body.buffer(&ob);
                utf8_buffers(&mut body, &elems);
            }
        }
    }
    let mut fields = vec![
        (0, Fv::I64(rows.len() as i64)),
        (1, Fv::Ref(Obj::Structs(body.nodes.clone(), 16))),
        (2, Fv::Ref(Obj::Structs(body.buffers.clone(), 16))),
    ];
    if lz4.is_some() {
        if ZSTD.with(std::cell::Cell::get) {
            // BodyCompression{codec: ZSTD, method: BUFFER}.
            fields.push((3, Fv::Ref(Obj::Table(vec![(0, Fv::U8(1))]))));
        } else {
            // BodyCompression{codec: LZ4_FRAME, method: BUFFER} (both defaults).
            fields.push((3, Fv::Ref(Obj::Table(vec![]))));
        }
    }
    let header = Obj::Table(fields);
    let mut out = message(3, header, body.bytes.len() as i64);
    out.extend_from_slice(&body.bytes);
    out
}
