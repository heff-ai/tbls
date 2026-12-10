//! tbls `datasource.AnalyzeHTTPResource`: the `http://` / `https://` datasource.
//!
//! ```go
//! req, err := http.NewRequest("GET", dsn.URL, nil)
//! for k, v := range dsn.Headers { req.Header.Add(k, v) }
//! client := &http.Client{Timeout: time.Duration(10) * time.Second}
//! resp, err := client.Do(req)
//! defer resp.Body.Close()
//! dec := json.NewDecoder(resp.Body)
//! if err := dec.Decode(s); err != nil { return nil, err }
//! if err := s.Repair(); err != nil { return nil, err }
//! ```
//!
//! The request (TLS with Go's verifier and system roots, `HTTP(S)_PROXY`/`NO_PROXY`,
//! redirects, transparent gzip, the 10 s client timeout) is `gohttp`'s; its errors are Go's
//! `*url.Error` texts. The response status is not checked (a 404 page is decoded as JSON).
//!
//! `json.Decoder` reads the body while it decodes, so what it sees depends on when the body
//! fails ([`decode_stream`]). Everything not reproduced is [`Error::Unsupported`].

use std::collections::BTreeMap;
use std::io::Read;

pub use datasource_rs::Error;
use schema_rs::Schema;

pub type Result<T> = std::result::Result<T, Error>;

fn from_http(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(m) => Error::Go(m),
        gohttp::Error::Unsupported(r) => Error::Unsupported(format!("gohttp: {r}")),
    }
}

/// Go `datasource.AnalyzeHTTPResource(dsn)` for `dsn.URL` = `url` and `dsn.Headers` =
/// `headers` (the caller has already done `Analyze`'s `dsn.tls` checks).
pub fn analyze_http_resource(url: &str, headers: &BTreeMap<String, String>) -> Result<Schema> {
    // Go ranges over a map: when two keys canonicalize to the same header, the order of
    // their values on the wire is random.
    let mut seen = std::collections::BTreeSet::new();
    for k in headers.keys() {
        if !seen.insert(gohttp::http::canonical_header_key(k)) {
            return Err(Error::Unsupported(format!(
                "dsn.headers keys that canonicalize alike ({k}): Go adds them in random order"
            )));
        }
    }
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut resp = match gohttp::http::analyze_http_resource_get(url, &headers) {
        // A write that races the server's TLS alert (client certificate required, TLS 1.3):
        // Go reports the alert, a broken pipe or an HTTP/2 setup error, depending on timing.
        Err(gohttp::Error::Go(t))
            if t.ends_with(": write: broken pipe") || t.contains(": remote error: tls: ") =>
        {
            return Err(Error::Unsupported(format!(
                "write racing a server close: {t}"
            )));
        }
        // With an https:// URL, the 10 s client timeout and the transport's 10 s TLS
        // handshake timeout race in Go when the handshake stalls: either text can win.
        Err(gohttp::Error::Go(t))
            if t.ends_with("(Client.Timeout exceeded while awaiting headers)")
                && (url.starts_with("https://") || t.contains("TLS handshake timeout")) =>
        {
            return Err(Error::Unsupported(format!(
                "timeout racing the TLS handshake timeout: {t}"
            )));
        }
        r => r.map_err(from_http)?,
    };
    let r = decode_stream(&mut resp.body);
    // Bytes after a response on a keep-alive connection: Go's transport logs them to
    // stderr (`Unsolicited response received on idle HTTP channel ...`) once the body
    // was read to its end; that log line is not reproduced.
    if gohttp::http::unsolicited_response_seen() || resp.body.has_bytes_after_body() {
        return Err(Error::Unsupported(
            "bytes after the response on a keep-alive connection (Go logs them)".into(),
        ));
    }
    r
}

/// One read of the body: bytes, end of body, or the Go text of the read error.
enum Chunk {
    Data(usize),
    Eof,
    Err(Error),
}

fn read_chunk(r: &mut dyn Read, buf: &mut [u8]) -> Chunk {
    loop {
        match r.read(buf) {
            Ok(0) => return Chunk::Eof,
            Ok(n) => return Chunk::Data(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Chunk::Err(from_http(gohttp::tls::go_error_of(&e))),
        }
    }
}

/// Whether Go's error text for a syntax error can depend on where the reads of the body
/// ended (a multi-byte rune or an escape cut by jsontext's buffer end is quoted
/// differently); the port only models full reads, so such texts decline.
fn read_size_dependent(msg: &str) -> bool {
    // `'\xNN'` with NN >= 0x80 is a byte of a (possibly cut) multi-byte rune.
    let high_byte = msg
        .match_indices("\\x")
        .any(|(i, _)| matches!(msg.as_bytes().get(i + 2), Some(b'8'..=b'9' | b'a'..=b'f')));
    !msg.is_ascii() || high_byte || msg.contains("escape")
}

/// `json.NewDecoder(body).Decode(s)` followed by `s.Repair()`.
///
/// jsontext's decoder stops reading once the first value is complete and processes every
/// byte it has before it reads again, so:
/// - the body ends (EOF): the bytes decode as from a file;
/// - a read fails: if the bytes so far hold a complete value followed by more bytes, or a
///   syntax error, Go never saw the failure and the bytes decide; if they hold no complete
///   value, Go returns the read error's text (`unexpected EOF` for a body cut short, the
///   client timeout's text, ...). A value ending exactly where the body failed declines
///   (whether jsontext reads on after it is not modelled).
pub fn decode_stream(body: &mut dyn Read) -> Result<Schema> {
    let mut data: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 32 << 10];
    let mut next_check = 64usize;
    let failure = loop {
        match read_chunk(body, &mut buf) {
            Chunk::Eof => break None,
            Chunk::Err(e) => break Some(e),
            Chunk::Data(n) => {
                data.extend_from_slice(buf.get(..n).unwrap_or_default());
                // Go returns as soon as the first value is complete: stop reading then
                // (checked at doubling sizes, so a large body is scanned O(n) times).
                if data.len() >= next_check {
                    next_check = data.len().saturating_mul(2);
                    if let Ok((_, end)) = gojson::decoder_first_value(&data)
                        && end < data.len()
                    {
                        break None;
                    }
                }
            }
        }
    };
    if let Some(read_err) = failure {
        match gojson::decoder_first_value(&data) {
            Ok((_, end)) if end < data.len() => {}
            Ok(_) => {
                return Err(Error::Unsupported(
                    "the body failed right after a complete JSON value".into(),
                ));
            }
            Err(m) if m == "EOF" || m == "unexpected EOF" => {
                // jsontext's fetch: an `ioError` that `transformSyntacticError` unwraps.
                return Err(read_err);
            }
            Err(_) => {}
        }
    }
    match Schema::load_json(&data) {
        Err(schema_rs::Error::Go(m))
            if read_size_dependent(&m) && gojson::decoder_first_value(&data).is_err() =>
        {
            Err(Error::Unsupported(format!(
                "JSON syntax error whose text depends on the body's read sizes: {m}"
            )))
        }
        r => Ok(r?),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    struct Chunks {
        parts: Vec<std::io::Result<Vec<u8>>>,
    }

    impl Read for Chunks {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.parts.is_empty() {
                return Ok(0);
            }
            match self.parts.remove(0) {
                Ok(b) => {
                    let n = b.len().min(out.len());
                    out[..n].copy_from_slice(&b[..n]);
                    Ok(n)
                }
                Err(e) => Err(e),
            }
        }
    }

    fn cut() -> std::io::Error {
        std::io::Error::other(gohttp::tls::GoIoError(gohttp::Error::Go(
            "unexpected EOF".into(),
        )))
    }

    fn run(parts: Vec<std::io::Result<Vec<u8>>>) -> Result<Schema> {
        decode_stream(&mut Chunks { parts })
    }

    #[test]
    fn eof_and_errors() {
        let ok = run(vec![Ok(br#"{"name":"a","tables":[]}"#.to_vec())]).unwrap();
        assert_eq!(ok.name, "a");
        assert_eq!(run(vec![]).unwrap_err(), Error::Go("EOF".into()));
        assert_eq!(
            run(vec![Ok(b"{\"name\"".to_vec())]).unwrap_err(),
            Error::Go("unexpected EOF".into())
        );
        assert_eq!(
            run(vec![Ok(b"{\"name\":tru}".to_vec())]).unwrap_err(),
            Error::Go("invalid character '}' in literal true (expecting 'e')".into())
        );
    }

    #[test]
    fn read_failure() {
        // Incomplete value: Go reports the read error.
        assert_eq!(
            run(vec![Ok(b"{\"name\":\"a\"".to_vec()), Err(cut())]).unwrap_err(),
            Error::Go("unexpected EOF".into())
        );
        // A syntax error before the failure wins.
        assert_eq!(
            run(vec![Ok(b"{\"name\" x".to_vec()), Err(cut())]).unwrap_err(),
            Error::Go("invalid character 'x' after object key".into())
        );
        // Complete value followed by more bytes: Go never sees the failure.
        let s = run(vec![Ok(b"{\"name\":\"a\"} ".to_vec()), Err(cut())]).unwrap();
        assert_eq!(s.name, "a");
        assert!(
            run(vec![Ok(b"{\"name\":\"a\"}".to_vec()), Err(cut())])
                .unwrap_err()
                .is_unsupported()
        );
    }
}
