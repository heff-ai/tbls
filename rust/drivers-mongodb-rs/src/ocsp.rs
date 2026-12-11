//! `x/mongo/driver/ocsp` of mongo-go-driver v1.17.10: the OCSP check `configureTLS` runs after
//! every verified TLS handshake (monitoring and application connections alike), on top of
//! gohttp's `golang.org/x/crypto/ocsp` primitives and its `ConnectionState` (verified chains,
//! stapled response).
//!
//! - The issuer is the second certificate of the first verified chain (the leaf itself for a
//!   chain of one); the request is `ocsp.CreateRequest(leaf, issuer, nil)` (SHA-1).
//! - A leaf with the TLS Feature (Must-Staple, value 5) extension needs a staple; a staple is
//!   parsed for the leaf (`ParseResponseForCert`), its delegate responder must carry the OCSP
//!   signing EKU unless it is the issuer (name or key hash), its validity window must hold.
//! - Without a staple: the client's cache (`ConcurrentCache`: only responses with a
//!   `nextUpdate` and a known status are kept, the latest `nextUpdate` wins), else, unless
//!   `tlsDisableOCSPEndpointCheck`, a `POST` of the request to the leaf's responder within
//!   5 s (any failure, non-200 status, unparsable or invalid answer, or `unknown` status: no
//!   verdict). A `revoked` verdict fails: `OCSP verification failed: certificate is revoked`.
//!
//! The responder request is the verification itself (operational, ADR-019: kept). Declined:
//! texts that print the current time (a staple outside its validity window), TLS Feature
//! extensions Go's `encoding/asn1` rejects, several responders answering differently (Go races
//! them; agreeing answers are fine).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gohttp::ocsp::{self as gocsp, GoTime};
use gohttp::x509::{Certificate, ExtKeyUsage};
use schema_rs::{Error, Result};

use crate::awscreds::AwsHttp;
use crate::goasn1::{self, Fields};

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

fn from_gohttp(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(s) => Error::Go(s),
        gohttp::Error::Unsupported(s) => Error::Unsupported(s),
    }
}

/// `ResponseDetails`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Details {
    status: i32,
    next_update: GoTime,
}

/// The cache key (`createCacheKey`): hash, issuer name hash, issuer key hash, serial.
type Key = (String, Vec<u8>, Vec<u8>, Vec<u8>);

/// What one client shares between its connections: the OCSP cache and the HTTP client
/// (`httputil.DefaultHTTPClient`).
pub struct State {
    cache: Mutex<HashMap<Key, Details>>,
    http: Arc<AwsHttp>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ocsp::State")
    }
}

impl State {
    pub fn new(http: Arc<AwsHttp>) -> Arc<State> {
        Arc::new(State {
            cache: Mutex::new(HashMap::new()),
            http,
        })
    }

    /// `ConcurrentCache.Update`.
    fn update(&self, key: Key, d: Details) -> Details {
        let unknown = d.status == gocsp::UNKNOWN;
        let has_update = !d.next_update.is_zero();
        let Ok(mut c) = self.cache.lock() else {
            return d;
        };
        let Some(&current) = c.get(&key) else {
            if !unknown && has_update {
                c.insert(key, d);
            }
            return d;
        };
        if unknown {
            return current;
        }
        if !has_update {
            c.remove(&key);
            return d;
        }
        if d.next_update > current.next_update {
            c.insert(key, d);
            return d;
        }
        current
    }

    /// `ConcurrentCache.Get`.
    fn get(&self, key: &Key) -> Option<Details> {
        let mut c = self.cache.lock().ok()?;
        let d = *c.get(key)?;
        if now() < d.next_update {
            return Some(d);
        }
        c.remove(key);
        None
    }
}

fn now() -> GoTime {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => GoTime {
            secs: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            nanos: d.subsec_nanos(),
        },
        Err(_) => GoTime::zero(),
    }
}

const OID_TLS_FEATURE: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 1, 24];

/// `isMustStapleCertificate`: the TLS Feature extension as `[]*big.Int` holds 5.
fn must_staple(leaf: &Certificate) -> Result<bool> {
    let oid_der: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18];
    let _ = OID_TLS_FEATURE;
    let Some(ext) = leaf.extensions.iter().find(|e| e.id == oid_der) else {
        return Ok(false);
    };
    let decline = || unsupported("a TLS Feature extension Go's encoding/asn1 may reject");
    // asn1.Unmarshal(value, &[]*big.Int): a SEQUENCE OF INTEGER (trailing bytes ignored).
    let mut top = Fields::new(&ext.value);
    let e = top
        .typed(goasn1::TAG_SEQUENCE, true, false)
        .map_err(|_| decline())?
        .ok_or_else(decline)?;
    let mut off = 0;
    let mut found = false;
    while off < e.content.len() {
        let (el, next) = goasn1::element(e.content, off).map_err(|_| decline())?;
        if el.class != goasn1::CLASS_UNIVERSAL || el.tag != goasn1::TAG_INTEGER || el.compound {
            return Err(decline());
        }
        let v = goasn1::parse_big(el.content).map_err(|_| decline())?;
        if !v.negative && v.magnitude == [5] {
            found = true;
        }
        off = next;
    }
    Ok(found)
}

/// `verifyResponse`: `Ok(Err(text))` for Go's error, `Err` when the text would print the
/// current time (declined by the caller where it is shown).
fn verify_response(
    leaf_issuer: &Certificate,
    req: &gocsp::Request,
    res: &gocsp::Response,
) -> std::result::Result<std::result::Result<(), String>, &'static str> {
    // verifyExtendedKeyUsage
    if let Some(cert) = &res.certificate {
        let names = res
            .raw_responder_name
            .as_ref()
            .is_some_and(|n| *n == leaf_issuer.raw_subject);
        let keys = res
            .responder_key_hash
            .as_ref()
            .is_some_and(|k| *k == req.issuer_key_hash);
        if !(names || keys) && !cert.ext_key_usage.contains(&ExtKeyUsage::OcspSigning) {
            return Ok(Err(
                "delegate responder certificate is missing the OCSP signing extended key usage"
                    .into(),
            ));
        }
    }
    let t = now();
    if res.this_update > t {
        return Err("thisUpdate after the current time");
    }
    if !res.next_update.is_zero() && res.next_update < t {
        return Err("nextUpdate before the current time");
    }
    Ok(Ok(()))
}

/// Go's `asn1.Unmarshal(b, &responseASN1{})` error for a non-empty `b` whose first byte is not
/// a SEQUENCE tag (0x30): `parseTagAndLength`'s own errors, else the `tags don't match` text
/// of `parseField` (Go 1.27.3 `encoding/asn1`). `None` for a `b` starting with 0x30 (the
/// rest is gohttp's `ParseResponseForCert`).
pub fn outer_tag_error(b: &[u8]) -> Option<String> {
    let structural = |m: &str| Some(format!("asn1: structure error: {m}"));
    let syntax = |m: &str| Some(format!("asn1: syntax error: {m}"));
    let first = *b.first()?;
    if first == 0x30 {
        return None;
    }
    let class = first >> 6;
    let compound = first & 0x20 != 0;
    let mut tag = i64::from(first & 0x1f);
    let mut off = 1;
    if tag == 0x1f {
        // parseBase128Int
        let mut v: i64 = 0;
        let mut shifted = 0;
        loop {
            if off >= b.len() {
                return syntax("truncated base 128 integer");
            }
            if shifted == 5 {
                return structural("base 128 integer too large");
            }
            let c = b[off];
            if shifted == 0 && c == 0x80 {
                return syntax("integer is not minimally encoded");
            }
            v = (v << 7) | i64::from(c & 0x7f);
            off += 1;
            shifted += 1;
            if c & 0x80 == 0 {
                if v > i64::from(i32::MAX) {
                    return structural("base 128 integer too large");
                }
                break;
            }
        }
        tag = v;
        if tag < 0x1f {
            return syntax("non-minimal tag");
        }
    }
    if off >= b.len() {
        return syntax("truncated tag or length");
    }
    let c = b[off];
    off += 1;
    let length: i64 = if c & 0x80 == 0 {
        i64::from(c & 0x7f)
    } else {
        let n = usize::from(c & 0x7f);
        if n == 0 {
            return syntax("indefinite length found (not DER)");
        }
        let mut l: i64 = 0;
        for _ in 0..n {
            if off >= b.len() {
                return syntax("truncated tag or length");
            }
            let d = b[off];
            off += 1;
            if l >= 1 << 23 {
                return structural("length too large");
            }
            l = (l << 8) | i64::from(d);
            if l == 0 {
                return structural("superfluous leading zeros in length");
            }
        }
        if l < 0x80 {
            return structural("non-minimal length");
        }
        l
    };
    structural(&format!(
        "tags don't match (16 vs {{class:{class} tag:{tag} length:{length} isCompound:{compound}}}) \
         {{optional:false explicit:false application:false private:false defaultValue:<nil> \
         tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}} responseASN1 @{off}"
    ))
}

/// `ocsp.Verify(ctx, conn.ConnectionState(), opts)` for a verified handshake.
pub fn verify(
    state: &State,
    verified_chains: &[Vec<Vec<u8>>],
    staple: &[u8],
    disable_endpoint_check: bool,
) -> Result<()> {
    let Some(chain) = verified_chains.first() else {
        return Err(unsupported(
            "a verified TLS handshake without verified chains",
        ));
    };
    let Some(leaf_der) = chain.first() else {
        return Err(unsupported("an empty verified chain"));
    };
    let leaf = gohttp::x509::parse_certificate(leaf_der).map_err(from_gohttp)?;
    let issuer = match chain.get(1) {
        // CheckSignatureFrom holds for a chain crypto/x509 verified.
        Some(der) => gohttp::x509::parse_certificate(der).map_err(from_gohttp)?,
        None => leaf.clone(),
    };
    let req_bytes = gocsp::create_request(&leaf, &issuer, None).map_err(from_gohttp)?;
    let req = gocsp::parse_request(&req_bytes).map_err(from_gohttp)?;
    let key: Key = (
        format!("{:?}", req.hash_algorithm),
        req.issuer_name_hash.clone(),
        req.issuer_key_hash.clone(),
        req.serial_number.clone(),
    );
    let details = 'details: {
        // processStaple
        if must_staple(&leaf)? && staple.is_empty() {
            return Err(Error::Go(
                "server provided a certificate with the Must-Staple extension but did not provide a stapled OCSP response".into(),
            ));
        }
        if !staple.is_empty() {
            if let Some(t) = outer_tag_error(staple) {
                return Err(Error::Go(format!("error parsing stapled response: {t}")));
            }
            let res = match gocsp::parse_response_for_cert(staple, Some(&leaf), Some(&issuer)) {
                Ok(r) => r,
                Err(gohttp::Error::Go(t)) => {
                    return Err(Error::Go(format!("error parsing stapled response: {t}")));
                }
                Err(gohttp::Error::Unsupported(u)) => return Err(unsupported(u)),
            };
            match verify_response(&issuer, &req, &res) {
                Ok(Ok(())) => {}
                Ok(Err(t)) => {
                    return Err(Error::Go(format!("error validating stapled response: {t}")));
                }
                Err(why) => {
                    return Err(unsupported(format!(
                        "a stapled OCSP response with {why} (Go prints the current time)"
                    )));
                }
            }
            let d = Details {
                status: res.status,
                next_update: res.next_update,
            };
            break 'details Some(state.update(key, d));
        }
        if let Some(d) = state.get(&key) {
            break 'details Some(d);
        }
        if disable_endpoint_check {
            break 'details None;
        }
        contact_responders(state, &leaf, &issuer, &req, &req_bytes)?.map(|d| state.update(key, d))
    };
    if details.is_some_and(|d| d.status == gocsp::REVOKED) {
        return Err(Error::Go(
            "OCSP verification failed: certificate is revoked".into(),
        ));
    }
    Ok(())
}

/// `contactResponders`: every responder the leaf names is asked at once (Go: one goroutine
/// each, under one 5 s context); the first conclusive answer wins in Go and cancels the rest.
/// When several responders answer conclusively and differently, which one Go takes is a race:
/// declined. Otherwise the verdict is the same whichever arrives first.
fn contact_responders(
    state: &State,
    leaf: &Certificate,
    issuer: &Certificate,
    req: &gocsp::Request,
    req_bytes: &[u8],
) -> Result<Option<Details>> {
    let answers: Vec<Result<Option<Details>>> = match leaf.ocsp_server.as_slice() {
        [] => return Ok(None),
        [one] => vec![ask_responder(state, one, leaf, issuer, req, req_bytes)],
        many => std::thread::scope(|s| {
            let handles: Vec<_> = many
                .iter()
                .map(|e| s.spawn(move || ask_responder(state, e, leaf, issuer, req, req_bytes)))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(unsupported("an OCSP responder thread panicked")))
                })
                .collect()
        }),
    };
    let mut verdict: Option<Details> = None;
    for a in answers {
        match a? {
            None => {}
            Some(d) if verdict.is_none_or(|v| v == d) => verdict = Some(d),
            Some(_) => {
                return Err(unsupported(
                    "OCSP responders that answer differently (Go takes the first answer of concurrent requests)",
                ));
            }
        }
    }
    Ok(verdict)
}

/// One responder of `contactResponders`: `None` for every failure Go ignores.
fn ask_responder(
    state: &State,
    endpoint: &str,
    leaf: &Certificate,
    issuer: &Certificate,
    req: &gocsp::Request,
    req_bytes: &[u8],
) -> Result<Option<Details>> {
    let Some((status, body)) = state.http.ocsp_post(endpoint, req_bytes)? else {
        return Ok(None);
    };
    if status != 200 {
        return Ok(None);
    }
    // A body that does not start with a SEQUENCE tag fails ocsp.ParseResponseForCert in Go
    // whatever follows (outer_tag_error); only the fact matters here (no verdict).
    if body.is_empty() || outer_tag_error(&body).is_some() {
        return Ok(None);
    }
    let res = match gocsp::parse_response_for_cert(&body, Some(leaf), Some(issuer)) {
        Ok(r) => r,
        Err(gohttp::Error::Go(_)) => return Ok(None),
        Err(gohttp::Error::Unsupported(u)) => return Err(unsupported(u)),
    };
    // verify_response's Err (a time window text Go prints with the current time) is an
    // error in Go too: no verdict either way.
    if !matches!(verify_response(issuer, req, &res), Ok(Ok(()))) || res.status == gocsp::UNKNOWN {
        return Ok(None);
    }
    Ok(Some(Details {
        status: res.status,
        next_update: res.next_update,
    }))
}
