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
pub fn compress(c: Compressor, data: &[u8]) -> Result<Vec<u8>> {
    match c {
        Compressor::Snappy => snap::raw::Encoder::new()
            .compress_vec(data)
            .map_err(|e| Error::Unsupported(format!("snappy compression: {e}"))),
        Compressor::Zlib(level) => {
            // compress/zlib levels: -2 HuffmanOnly, -1 default (6), 0..9; validated by the
            // connection string (-1..9) and stored with -1 as 6.
            let level = u8::try_from(level.clamp(0, 9)).unwrap_or(6);
            Ok(miniz_oxide::deflate::compress_to_vec_zlib(data, level))
        }
        Compressor::Zstd => Ok(ruzstd::encoding::compress_to_vec(
            data,
            ruzstd::encoding::CompressionLevel::Fastest,
        )),
    }
}

/// `DecompressPayload` for a reply; any failure (Go wraps it in a connection error naming the
/// connection id) declines.
pub fn decompress(id: u8, size: i32, data: &[u8]) -> Result<Vec<u8>> {
    let bad = |what: &str| {
        Error::Unsupported(format!(
            "a compressed reply that fails to decompress ({what}); Go's text names the connection"
        ))
    };
    let size = usize::try_from(size).map_err(|_| bad("negative size"))?;
    let out = match id {
        0 => data.to_vec(),
        1 => {
            let n = snap::raw::decompress_len(data).map_err(|_| bad("snappy length"))?;
            if n != size {
                return Err(bad("snappy size"));
            }
            snap::raw::Decoder::new()
                .decompress_vec(data)
                .map_err(|_| bad("snappy"))?
        }
        2 => {
            let mut out =
                miniz_oxide::inflate::decompress_to_vec_zlib(data).map_err(|_| bad("zlib"))?;
            if out.len() < size {
                return Err(bad("zlib short"));
            }
            out.truncate(size);
            out
        }
        3 => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(data).map_err(|_| bad("zstd"))?;
            let mut out = Vec::with_capacity(size);
            dec.read_to_end(&mut out).map_err(|_| bad("zstd"))?;
            if out.len() != size {
                return Err(bad("zstd size"));
            }
            out
        }
        _ => return Err(bad("unknown compressor id")),
    };
    Ok(out)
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
            let z = compress(c, &data).unwrap();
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
}
