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
//! fails ([`decode_stream`]). Where Go's outcome depends on timing (read sizes, races), the
//! port gives one of Go's outcomes deterministically; nothing falls back to Go.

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
    // their values on the wire is random (D8). The port adds them in the map's (sorted key)
    // order, one of the orders Go produces.
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // Races Go resolves by timing (G): a write racing the server's TLS alert (Go reports the
    // alert, a broken pipe or an HTTP/2 setup error) and the 10 s client timeout racing the
    // transport's 10 s TLS handshake timeout. The port reports the error its own transport
    // saw first, which is always one of Go's possible texts.
    let mut resp = gohttp::http::analyze_http_resource_get(url, &headers).map_err(from_http)?;
    // Bytes after a response on a keep-alive connection: Go's transport may log them to
    // stderr (`Unsolicited response received on idle HTTP channel ...`) from its read loop,
    // racing the process exit (G). That internal transport diagnostic is not printed; the
    // result is Go's (the bytes never reach the decoder).
    decode_stream(&mut resp.body)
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

/// `json.NewDecoder(body).Decode(s)` followed by `s.Repair()`.
///
/// jsontext's decoder stops reading once the first value is complete and processes every
/// byte it has before it reads again, so:
/// - the body ends (EOF): the bytes decode as from a file;
/// - a read fails: if the bytes so far hold a complete value followed by more bytes, or a
///   syntax error, Go never saw the failure and the bytes decide; if they hold no complete
///   value, Go returns the read error's text (`unexpected EOF` for a body cut short, the
///   client timeout's text, ...). A value ending exactly where the body failed: Go's
///   decoder returns at an object's, array's, string's or literal's last byte without
///   reading on, so the value is decoded; a number needs one more byte to end, so Go sees
///   the read error.
/// - a syntax error whose text depends on where Go's reads of the body ended (a multi-byte
///   rune or an escape cut by jsontext's buffer end) is reported as for a whole-body read
///   (deterministic; Go's text varies with network read sizes).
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
            Ok((start, _)) => {
                // A number at the end of the body needs another read to end (Go then sees
                // the failure); any other value is complete at its last byte.
                if matches!(data.get(start), Some(b'-' | b'0'..=b'9')) {
                    return Err(read_err);
                }
            }
            Err(m) if m == "EOF" || m == "unexpected EOF" => {
                // jsontext's fetch: an `ioError` that `transformSyntacticError` unwraps.
                return Err(read_err);
            }
            Err(_) => {}
        }
    }
    Ok(Schema::load_json(&data)?)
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
        // A complete value ending exactly where the body failed: Go returns it.
        let s = run(vec![Ok(b"{\"name\":\"a\"}".to_vec()), Err(cut())]).unwrap();
        assert_eq!(s.name, "a");
        // A number ending there needs one more read: Go reports the failure.
        assert_eq!(
            run(vec![Ok(b"12".to_vec()), Err(cut())]).unwrap_err(),
            Error::Go("unexpected EOF".into())
        );
        // A syntax error at a rune beyond ASCII: the whole-body text, deterministic.
        let whole = Schema::load_json("{\"name\" é".as_bytes()).unwrap_err();
        assert_eq!(
            run(vec![Ok("{\"name\" é".as_bytes().to_vec())]).unwrap_err(),
            Error::from(whole)
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod server_tests {
    use super::*;
    use std::io::Write;

    /// D8: two `dsn.headers` keys that canonicalize alike are both sent, in key order (one of
    /// the orders Go's map range produces), and the request succeeds (formerly a decline).
    #[test]
    fn colliding_header_keys_are_sent_in_key_order() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = c.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let body = br#"{"name":"h","tables":[]}"#;
            write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            c.write_all(body).unwrap();
            String::from_utf8(req).unwrap()
        });
        let mut h = BTreeMap::new();
        h.insert("X-Test".to_string(), "upper".to_string());
        h.insert("x-test".to_string(), "lower".to_string());
        let s = analyze_http_resource(&format!("http://{addr}/schema.json"), &h).unwrap();
        assert_eq!(s.name, "h");
        let req = srv.join().unwrap();
        let a = req.find("X-Test: upper").unwrap();
        let b = req.find("X-Test: lower").unwrap();
        assert!(a < b, "{req}");
    }
}
