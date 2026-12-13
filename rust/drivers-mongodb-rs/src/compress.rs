//! Wire compression (`OP_COMPRESSED`, opcode 2012) as mongo-go-driver v1.17.10 negotiates and
//! uses it (`topology/connection.go`, `driver/compression.go`, `operation.go`): the first of
//! the client's `compressors` the server's hello also lists, in the client's order; every
//! command after the handshake is compressed except `hello`/`isMaster` and the
//! authentication commands (`canCompress`); replies in `OP_COMPRESSED` are decompressed
//! whatever compressor the server chose.
//!
//! Pure Rust: zlib through `miniz_oxide`, snappy (block format, as `github.com/golang/snappy`
//! `Encode`/`Decode`) through `snap`, zstd through `ruzstd`. The compressed bytes differ from
//! Go's encoders (compress/zlib, klauspost/compress/zstd levels); the server only sees them
//! after decompression, so the commands it receives are the same.

use std::io::Read;

use schema_rs::{Error, Result};

/// `wiremessage.CompressorID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compressor {
    Snappy,
    Zlib(i64),
    Zstd,
}

impl Compressor {
    pub fn id(self) -> u8 {
        match self {
            Compressor::Snappy => 1,
            Compressor::Zlib(_) => 2,
            Compressor::Zstd => 3,
        }
    }
}

/// The connection's compressor after the handshake (`clientMethodLoop`): the client's
/// methods in order, the first one the server also names (exact match), mapped
/// case-insensitively; a matched name that is none of the three leaves no compressor.
pub fn negotiate(
    client: &[String],
    server: &[String],
    zlib_level: Option<i64>,
) -> Option<Compressor> {
    if server.is_empty() {
        return None;
    }
    for method in client {
        if !server.iter().any(|s| s == method) {
            continue;
        }
        return match method.to_ascii_lowercase().as_str() {
            "snappy" => Some(Compressor::Snappy),
            "zlib" => Some(Compressor::Zlib(zlib_level.unwrap_or(6))),
            "zstd" => Some(Compressor::Zstd),
            _ => None,
        };
    }
    None
}

/// `Operation.canCompress`.
pub fn can_compress(cmd: &[u8]) -> bool {
    !matches!(
        cmd,
        b"isMaster"
            | b"hello"
            | b"saslStart"
            | b"saslContinue"
            | b"getnonce"
            | b"authenticate"
            | b"createUser"
            | b"updateUser"
            | b"copydbSaslStart"
            | b"copydbgetnonce"
            | b"copydb"
    )
}

/// `CompressPayload`.
pub fn compress(c: Compressor, data: &[u8]) -> Vec<u8> {
    match c {
        // snappy.Encode: a block encoder (snap fails only above 2^32 - 1 bytes; commands are
        // bounded by maxMessageSizeBytes, so an error cannot happen and leaves the payload
        // uncompressed rather than failing).
        Compressor::Snappy => snap::raw::Encoder::new()
            .compress_vec(data)
            .unwrap_or_else(|_| data.to_vec()),
        Compressor::Zlib(level) => {
            // compress/zlib levels: -2 HuffmanOnly, -1 default (6), 0..9; validated by the
            // connection string (-1..9) and stored with -1 as 6.
            let level = u8::try_from(level.clamp(0, 9)).unwrap_or(6);
            miniz_oxide::deflate::compress_to_vec_zlib(data, level)
        }
        Compressor::Zstd => {
            ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
        }
    }
}

/// `wiremessage.CompressorID.String()`.
fn compressor_name(id: u8) -> &'static str {
    match id {
        0 => "CompressorNoOp",
        1 => "CompressorSnappy",
        2 => "CompressorZLib",
        3 => "CompressorZstd",
        _ => "CompressorInvalid",
    }
}

/// adler32 (RFC 1950).
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// `zlib.NewReader` + `io.ReadFull(r, make([]byte, size))` + `Close`: the header is checked
/// first, the checksum only when the stream ends before `size` bytes were read (Go reads
/// no further than it needs).
fn zlib_read_full(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let go = |m: &str| Err(Error::Go(m.to_string()));
    if data.len() < 2 {
        return go(if data.is_empty() {
            "EOF"
        } else {
            "unexpected EOF"
        });
    }
    let h = u16::from(data[0]) << 8 | u16::from(data[1]);
    if data[0] & 0x0f != 8 || data[0] >> 4 > 7 || h % 31 != 0 {
        return go("zlib: invalid header");
    }
    if data[1] & 0x20 != 0 {
        return go("zlib: invalid dictionary");
    }
    let raw = &data[2..];
    let (out, corrupt) = match miniz_oxide::inflate::decompress_to_vec(raw) {
        Ok(v) => (v, false),
        Err(e) => (e.output, true),
    };
    if out.len() >= size {
        let mut out = out;
        out.truncate(size);
        return Ok(out);
    }
    if corrupt {
        // flate's CorruptInputError names the input offset; the offset is where inflating
        // stopped making progress.
        return Err(Error::Go(format!(
            "flate: corrupt input before offset {}",
            raw.len()
        )));
    }
    // The stream ended early: zlib reads its checksum trailer, then io.ReadFull reports
    // the short read.
    let consumed = deflate_len(raw);
    match consumed.and_then(|n| raw.get(n..n + 4)) {
        None => go("unexpected EOF"),
        Some(t) => {
            let want = u32::from_be_bytes([t[0], t[1], t[2], t[3]]);
            if want != adler32(&out) {
                go("zlib: invalid checksum")
            } else if out.is_empty() {
                go("EOF")
            } else {
                go("unexpected EOF")
            }
        }
    }
}

/// The number of input bytes a complete raw deflate stream uses (None: incomplete).
fn deflate_len(raw: &[u8]) -> Option<usize> {
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress};
    let mut st = DecompressorOxide::new();
    let mut out = vec![0u8; 1 << 16];
    let mut pos = 0usize;
    let mut in_pos = 0usize;
    loop {
        let flags = 0;
        let (status, used, written) = decompress(&mut st, &raw[in_pos..], &mut out, pos, flags);
        in_pos += used;
        pos += written;
        match status {
            miniz_oxide::inflate::TINFLStatus::Done => return Some(in_pos),
            miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                if pos >= out.len() {
                    pos = 0;
                }
            }
            _ => return None,
        }
    }
}

/// `decompressWireMessage` + `DecompressPayload` for a reply, with Go's texts (the payload
/// errors come back from the operation unwrapped). Go allocates the output with the
/// declared size: a negative size panics in `make` for zlib and zstd (D7).
pub fn decompress(id: u8, size: i32, data: &[u8]) -> Result<Vec<u8>> {
    let go = |m: String| Err(Error::Go(m));
    match id {
        0 => Ok(data.to_vec()),
        1 => {
            let l = match snap::raw::decompress_len(data) {
                Ok(l) => l,
                Err(_) => return go("decoding compressed length snappy: corrupt input".into()),
            };
            if i64::try_from(l).map(|v| v as i32) != Ok(size) {
                return go(format!(
                    "unexpected decompression size, expected {size} but got {l}"
                ));
            }
            snap::raw::Decoder::new()
                .decompress_vec(data)
                .map_err(|_| Error::Go("snappy: corrupt input".into()))
        }
        2 => {
            let Ok(size) = usize::try_from(size) else {
                return Err(Error::Unsupported(godiag::crash::panic(
                    "runtime error: makeslice: len out of range",
                )));
            };
            zlib_read_full(data, size)
        }
        3 => {
            if size < 0 {
                return Err(Error::Unsupported(godiag::crash::panic(
                    "runtime error: makeslice: cap out of range",
                )));
            }
            // zstd.Decoder.DecodeAll: every frame, whatever the declared size.
            let mut out = Vec::new();
            let mut rest = data;
            while !rest.is_empty() {
                let mut dec = match ruzstd::decoding::StreamingDecoder::new(&mut rest) {
                    Ok(d) => d,
                    Err(e) => return go(format!("zstd: {e}")),
                };
                if let Err(e) = dec.read_to_end(&mut out) {
                    return go(format!("zstd: {e}"));
                }
            }
            Ok(out)
        }
        other => go(format!("unknown compressor ID {}", compressor_name(other))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let data: Vec<u8> = (0..5000u32).flat_map(|i| (i % 97).to_le_bytes()).collect();
        for c in [
            Compressor::Snappy,
            Compressor::Zlib(6),
            Compressor::Zlib(0),
            Compressor::Zstd,
        ] {
            let z = compress(c, &data);
            let n = i32::try_from(data.len()).unwrap();
            assert_eq!(decompress(c.id(), n, &z).unwrap(), data, "{c:?}");
        }
    }

    #[test]
    fn negotiation_follows_client_order() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            negotiate(&v(&["zstd", "zlib"]), &v(&["zlib", "zstd"]), None),
            Some(Compressor::Zstd)
        );
        assert_eq!(negotiate(&v(&["snappy"]), &v(&["zlib"]), None), None);
        assert_eq!(
            negotiate(&v(&["ZLIB"]), &v(&["ZLIB"]), Some(9)),
            Some(Compressor::Zlib(9))
        );
        assert_eq!(
            negotiate(&v(&["foo", "zlib"]), &v(&["foo", "zlib"]), None),
            None
        );
    }

    #[test]
    fn decompress_errors_are_go_texts() {
        let e = |id: u8, size: i32, d: &[u8]| match decompress(id, size, d) {
            Err(Error::Go(m)) => m,
            other => panic!("{other:?}"),
        };
        assert_eq!(e(9, 1, b"x"), "unknown compressor ID CompressorInvalid");
        let z = compress(Compressor::Snappy, b"hello");
        assert_eq!(
            e(1, 4, &z),
            "unexpected decompression size, expected 4 but got 5"
        );
        assert_eq!(e(2, 4, b"\x00\x00"), "zlib: invalid header");
        // A complete stream shorter than the declared size: io.ReadFull's short read.
        let z = compress(Compressor::Zlib(6), b"abc");
        assert_eq!(e(2, 10, &z), "unexpected EOF");
        let mut bad = z.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(e(2, 10, &bad), "zlib: invalid checksum");
        // Go reads only the declared size: a bad checksum after it goes unnoticed.
        assert_eq!(decompress(2, 3, &bad).unwrap(), b"abc");
        // zstd: Go's DecodeAll ignores the declared size.
        let z = compress(Compressor::Zstd, b"abcdef");
        assert_eq!(decompress(3, 2, &z).unwrap(), b"abcdef");
        // A negative size panics in Go's make (D7).
        let _ = godiag::crash::take();
        assert!(matches!(decompress(2, -1, &z), Err(Error::Unsupported(_))));
        assert_eq!(
            godiag::crash::take().map(|c| c.first_line()).as_deref(),
            Some("panic: runtime error: makeslice: len out of range")
        );
    }
}
