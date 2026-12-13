//! Copied from crates/gohttp (src/h2/hpack.rs), whose HPACK module is private.
//! HPACK (RFC 7541): a full decoder (static and dynamic tables, Huffman) and a minimal
//! encoder (literal header fields without indexing, no Huffman: always valid).

use std::collections::VecDeque;

use super::hpack_tables::{HUFFMAN_CODES, HUFFMAN_LENS, STATIC_TABLE};

/// A decoding failure (`COMPRESSION_ERROR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpackError(pub &'static str);

/// Huffman decoding tree: node -> [child for 0, child for 1]; leaves are `-(sym+1)`.
struct Tree {
    nodes: Vec<[i32; 2]>,
}

impl Tree {
    fn build() -> Tree {
        let mut t = Tree {
            nodes: vec![[0, 0]],
        };
        for sym in 0..257usize {
            let (code, len) = if sym == 256 {
                (0x3fff_ffffu32, 30u8)
            } else {
                (
                    HUFFMAN_CODES.get(sym).copied().unwrap_or(0),
                    HUFFMAN_LENS.get(sym).copied().unwrap_or(0),
                )
            };
            let mut node = 0usize;
            for i in (0..len).rev() {
                let bit = ((code >> i) & 1) as usize;
                let last = i == 0;
                let next = t
                    .nodes
                    .get(node)
                    .and_then(|n| n.get(bit))
                    .copied()
                    .unwrap_or(0);
                if last {
                    if let Some(x) = t.nodes.get_mut(node).and_then(|n| n.get_mut(bit)) {
                        *x = -(sym as i32 + 1);
                    }
                } else if next > 0 {
                    node = next as usize;
                } else {
                    t.nodes.push([0, 0]);
                    let idx = t.nodes.len() - 1;
                    if let Some(x) = t.nodes.get_mut(node).and_then(|n| n.get_mut(bit)) {
                        *x = idx as i32;
                    }
                    node = idx;
                }
            }
        }
        t
    }
}

fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, HpackError> {
    static TREE: std::sync::OnceLock<Tree> = std::sync::OnceLock::new();
    let tree = TREE.get_or_init(Tree::build);
    let mut out = Vec::with_capacity(data.len() * 8 / 5);
    let mut node = 0usize;
    let mut depth = 0u32;
    let mut all_ones = true;
    for &byte in data {
        for i in (0..8).rev() {
            let bit = usize::from((byte >> i) & 1);
            all_ones &= bit == 1;
            depth += 1;
            let next = tree
                .nodes
                .get(node)
                .and_then(|n| n.get(bit))
                .copied()
                .unwrap_or(0);
            if next < 0 {
                let sym = (-next - 1) as usize;
                if sym == 256 {
                    return Err(HpackError("hpack: EOS in Huffman string"));
                }
                out.push(sym as u8);
                node = 0;
                depth = 0;
                all_ones = true;
            } else if next == 0 {
                return Err(HpackError("hpack: invalid Huffman-encoded data"));
            } else {
                node = next as usize;
            }
        }
    }
    if depth > 7 || !all_ones {
        return Err(HpackError("hpack: invalid Huffman-encoded data"));
    }
    Ok(out)
}

/// Decodes an integer with an `n`-bit prefix at `data[*p]`.
fn read_int(data: &[u8], p: &mut usize, n: u32) -> Result<u64, HpackError> {
    let max = (1u64 << n) - 1;
    let first = u64::from(*data.get(*p).ok_or(HpackError("hpack: truncated integer"))?) & max;
    *p += 1;
    if first < max {
        return Ok(first);
    }
    let mut v = max;
    let mut m = 0u32;
    loop {
        let b = *data.get(*p).ok_or(HpackError("hpack: truncated integer"))?;
        *p += 1;
        v = v
            .checked_add(u64::from(b & 0x7f) << m)
            .ok_or(HpackError("hpack: integer overflow"))?;
        m += 7;
        if b & 0x80 == 0 {
            return Ok(v);
        }
        if m > 56 {
            return Err(HpackError("hpack: integer overflow"));
        }
    }
}

fn read_string(data: &[u8], p: &mut usize) -> Result<Vec<u8>, HpackError> {
    let huff = data.get(*p).is_some_and(|b| b & 0x80 != 0);
    let len = usize::try_from(read_int(data, p, 7)?).map_err(|_| HpackError("hpack: length"))?;
    let end = p.checked_add(len).ok_or(HpackError("hpack: length"))?;
    let raw = data
        .get(*p..end)
        .ok_or(HpackError("hpack: truncated string"))?;
    *p = end;
    if huff {
        huffman_decode(raw)
    } else {
        Ok(raw.to_vec())
    }
}

/// Decoded header fields (name, value).
pub type Fields = Vec<(Vec<u8>, Vec<u8>)>;

/// An HPACK decoder with its dynamic table.
#[derive(Debug)]
pub struct Decoder {
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max_size: usize,
    /// The limit we advertised (SETTINGS_HEADER_TABLE_SIZE).
    allowed_max: usize,
}

impl Default for Decoder {
    fn default() -> Decoder {
        Decoder {
            table: VecDeque::new(),
            size: 0,
            max_size: 4096,
            allowed_max: 4096,
        }
    }
}

impl Decoder {
    fn evict(&mut self) {
        while self.size > self.max_size {
            match self.table.pop_back() {
                Some((n, v)) => self.size -= 32 + n.len() + v.len(),
                None => break,
            }
        }
    }

    fn insert(&mut self, n: Vec<u8>, v: Vec<u8>) {
        let sz = 32 + n.len() + v.len();
        self.size += sz;
        self.table.push_front((n, v));
        self.evict();
    }

    fn get(&self, idx: u64) -> Result<(Vec<u8>, Vec<u8>), HpackError> {
        let i = usize::try_from(idx).map_err(|_| HpackError("hpack: bad index"))?;
        if i == 0 {
            return Err(HpackError("hpack: index 0"));
        }
        if let Some((n, v)) = STATIC_TABLE.get(i - 1) {
            return Ok((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        self.table
            .get(i - 1 - STATIC_TABLE.len())
            .cloned()
            .ok_or(HpackError("hpack: invalid indexed representation index"))
    }

    /// Decodes a complete header block.
    pub fn decode(&mut self, data: &[u8]) -> Result<Fields, HpackError> {
        let mut out = Vec::new();
        let mut p = 0usize;
        while p < data.len() {
            let b = data.get(p).copied().unwrap_or(0);
            if b & 0x80 != 0 {
                let idx = read_int(data, &mut p, 7)?;
                out.push(self.get(idx)?);
            } else if b & 0x40 != 0 {
                let idx = read_int(data, &mut p, 6)?;
                let name = if idx == 0 {
                    read_string(data, &mut p)?
                } else {
                    self.get(idx)?.0
                };
                let value = read_string(data, &mut p)?;
                self.insert(name.clone(), value.clone());
                out.push((name, value));
            } else if b & 0x20 != 0 {
                let sz = usize::try_from(read_int(data, &mut p, 5)?)
                    .map_err(|_| HpackError("hpack: table size"))?;
                if sz > self.allowed_max {
                    return Err(HpackError("hpack: dynamic table size update too large"));
                }
                self.max_size = sz;
                self.evict();
            } else {
                let idx = read_int(data, &mut p, 4)?;
                let name = if idx == 0 {
                    read_string(data, &mut p)?
                } else {
                    self.get(idx)?.0
                };
                let value = read_string(data, &mut p)?;
                out.push((name, value));
            }
        }
        Ok(out)
    }
}

fn write_int(out: &mut Vec<u8>, first: u8, n: u32, mut v: u64) {
    let max = (1u64 << n) - 1;
    if v < max {
        out.push(first | v as u8);
        return;
    }
    out.push(first | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Encodes headers as literal fields without indexing (new names, raw strings).
pub fn encode(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in headers {
        out.push(0x00);
        write_int(&mut out, 0, 7, n.len() as u64);
        out.extend_from_slice(n.as_bytes());
        write_int(&mut out, 0, 7, v.len() as u64);
        out.extend_from_slice(v.as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7541_c4_huffman_requests() {
        // RFC 7541 C.4.1 - C.4.3 (requests with Huffman coding, shared dynamic table).
        let mut d = Decoder::default();
        let h = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("00"), 16).unwrap_or(0))
                .collect()
        };
        let r1 = d
            .decode(&h("828684418cf1e3c2e5f23a6ba0ab90f4ff"))
            .unwrap_or_default();
        assert_eq!(
            r1.get(3).map(|x| x.1.clone()),
            Some(b"www.example.com".to_vec())
        );
        let r2 = d.decode(&h("828684be5886a8eb10649cbf")).unwrap_or_default();
        assert_eq!(r2.get(4).map(|x| x.1.clone()), Some(b"no-cache".to_vec()));
        let r3 = d
            .decode(&h("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"))
            .unwrap_or_default();
        assert_eq!(
            r3.get(4).cloned(),
            Some((b"custom-key".to_vec(), b"custom-value".to_vec()))
        );
        assert_eq!(d.size, 164);
        let enc = encode(&[(":path".into(), "/a".into())]);
        let mut d2 = Decoder::default();
        assert_eq!(
            d2.decode(&enc).unwrap_or_default(),
            vec![(b":path".to_vec(), b"/a".to_vec())]
        );
    }
}
