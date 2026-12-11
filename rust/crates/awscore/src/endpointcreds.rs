//! Container credentials: `credentials/endpointcreds` (v1.21.0) with its internal client
//! (`GetCredentials`: a GET of the container endpoint with `Accept: application/json` and the
//! authorization token, the standard retryer plus 429 retries, no SDK user agent, no
//! operation error wrapper).

use gcpauth::gojson::{self, FieldDef, Kind, StructDef, Ty};
use gohttp::http::Request;

use crate::awscfg::{self, CredSpec, Credentials};
use crate::client::{OpError, OpResult};
use crate::goerr::{GoError, Layer, Leaf};
use crate::http::{BodyErr, HttpClient, SendError};
use crate::retry::{AttemptOut, Backoff, Retryer};
use crate::rt::Runtime;

pub struct HttpProvider {
    url: String,
    auth_token: String,
    auth_token_file: String,
    sources: Vec<&'static str>,
    http: HttpClient,
    retryer: Retryer,
}

static OUTPUT: StructDef = StructDef {
    name: "GetCredentialsOutput",
    type_string: "client.GetCredentialsOutput",
    fields: &[
        FieldDef {
            name: "Expiration",
            ty: Ty::Time,
            embedded_in: None,
        },
        FieldDef {
            name: "AccessKeyID",
            ty: Ty::Str,
            embedded_in: None,
        },
        FieldDef {
            name: "SecretAccessKey",
            ty: Ty::Str,
            embedded_in: None,
        },
        FieldDef {
            name: "Token",
            ty: Ty::Str,
            embedded_in: None,
        },
        FieldDef {
            name: "AccountID",
            ty: Ty::Str,
            embedded_in: None,
        },
    ],
};

static ENDPOINT_ERROR: StructDef = StructDef {
    name: "EndpointError",
    type_string: "client.EndpointError",
    fields: &[
        FieldDef {
            name: "code",
            ty: Ty::Str,
            embedded_in: None,
        },
        FieldDef {
            name: "message",
            ty: Ty::Str,
            embedded_in: None,
        },
    ],
};

fn unsupported<T>(m: impl Into<String>) -> OpResult<T> {
    Err(crate::client::failure(m))
}

/// `json.NewDecoder(r).Decode(&p)` with `p` a nil `*T`: `Ok(None)` for `null`.
fn decode_ptr(body: &[u8], def: &'static StructDef) -> Result<Option<gojson::Rec>, OpError> {
    let (s, e) = gojson::decoder_first_value(body).map_err(|t| OpError::Go(GoError::text(t)))?;
    let sub = body.get(s..e).unwrap_or_default();
    let node = gojson::parse_valid(sub);
    if matches!(node.kind, Kind::Null) {
        return Ok(None);
    }
    match gojson::decode_node_struct(sub, &node, def, "") {
        Ok(r) => Ok(Some(r)),
        Err(gojson::DecodeError::Go(t)) => Err(OpError::Go(GoError::text(t))),
        Err(gojson::DecodeError::Unsupported(u)) => unsupported(u),
    }
}

impl HttpProvider {
    pub fn new(spec: &CredSpec) -> OpResult<HttpProvider> {
        let CredSpec::Http {
            cfg,
            url,
            auth_token,
            auth_token_file,
            sources,
        } = spec
        else {
            // (Callers pass the spec they matched on.)
            return unsupported("internal error: not a container credentials provider");
        };
        // endpointcreds builds its own default BuildableClient: no custom CA bundle.
        let http = HttpClient::new(&cfg.sources_env, None, "legacy")
            .map_err(|e| crate::client::failure(e.to_string()))?;
        let mut retryer = Retryer::new(3, Backoff::Jitter { base: 50_000_000 });
        retryer.too_many_requests = true;
        Ok(HttpProvider {
            url: url.clone(),
            auth_token: auth_token.clone(),
            auth_token_file: auth_token_file.clone(),
            sources: sources.clone(),
            http,
            retryer,
        })
    }

    pub fn sources(&self) -> Vec<&'static str> {
        self.sources.clone()
    }

    fn resolve_auth_token(&self) -> Result<String, OpError> {
        let mut token = self.auth_token.clone();
        if !self.auth_token_file.is_empty() {
            token = match awscfg::read_file(&self.auth_token_file) {
                // Header values are text here: invalid bytes become U+FFFD.
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(schema_rs::Error::Go(e)) => {
                    return Err(OpError::Go(GoError::text(format!(
                        "failed to read authorization token from {}: {e}",
                        self.auth_token_file
                    ))));
                }
                Err(schema_rs::Error::Unsupported(u)) => return unsupported(u),
            };
        }
        if token.contains(['\r', '\n']) {
            return Err(OpError::Go(GoError::text(
                "authorization token contains invalid newline sequence",
            )));
        }
        Ok(token)
    }

    /// `Provider.Retrieve`.
    pub fn retrieve(&self, rt: &Runtime) -> OpResult<Credentials> {
        let wrap = |e: OpError| match e {
            OpError::Go(g) => OpError::Go(g.prefix("failed to load credentials, ")),
            u => u,
        };
        let token = match self.resolve_auth_token() {
            Ok(t) => t,
            Err(OpError::Go(g)) => {
                return Err(wrap(OpError::Go(GoError::text(format!(
                    "resolve auth token: {g}"
                )))));
            }
            Err(u) => return Err(u),
        };
        let mut f = |attempt: usize, _skew: i64| self.attempt(attempt, &token);
        let rec = self.retryer.run(rt, &[], None, &mut f).map_err(wrap)?;
        let exp = decoded_time(&rec.str("Expiration"));
        Ok(Credentials {
            access_key_id: rec.str("AccessKeyID"),
            secret_access_key: rec.str("SecretAccessKey"),
            session_token: rec.str("Token"),
            account_id: rec.str("AccountID"),
            expires: exp,
        })
    }

    fn attempt(&self, attempt: usize, token: &str) -> AttemptOut<gojson::Rec> {
        let out = |res| AttemptOut {
            res,
            skew: None,
            retry_after: None,
        };
        let mut req = match Request::new("GET", &self.url, None) {
            Ok(r) => r,
            Err(gohttp::Error::Go(t)) => {
                return out(Err(OpError::Go(GoError::text(format!(
                    "failed to parse endpoint, {t}"
                )))));
            }
            Err(gohttp::Error::Unsupported(u)) => return out(unsupported(u)),
        };
        if !matches!(req.url.scheme.as_str(), "http" | "https") {
            return out(unsupported(
                "a container endpoint scheme other than http/https",
            ));
        }
        req.header.set("Accept", "application/json");
        if !token.is_empty() {
            req.header.set("Authorization", token);
        }
        req.header.set(
            "Amz-Sdk-Request",
            &format!("attempt={attempt}; max={}", self.retryer.max_attempts),
        );
        let host = if req.host.is_empty() {
            req.url.host.clone()
        } else {
            req.host.clone()
        };
        if let Err(e) = crate::endpoints::validate_endpoint_host(&host) {
            return out(Err(OpError::Go(GoError::text(e))));
        }
        let resp = match self.http.send(req) {
            Ok(r) => r,
            Err(SendError::Go(e)) => return out(Err(OpError::Go(e))),
            Err(SendError::Unsupported(u)) => return out(unsupported(u)),
        };
        let deser = |t: String| OpError::Go(GoError::text(t).wrap(Layer::Deserialization));
        let body = match resp.body {
            Ok(b) => b,
            // The reader that meets the error: the JSON decoder of the output or of a JSON
            // error, else `io.ReadAll` of the error body.
            Err(BodyErr::Go(t)) | Err(BodyErr::Unsupported(t)) => {
                let what = if (200..300).contains(&resp.status) {
                    "failed to deserialize json response"
                } else if resp.header.get("Content-Type") == "application/json" {
                    "failed to decode error message"
                } else {
                    "read response"
                };
                return out(Err(deser(format!("{what}, {t}"))));
            }
        };
        if !(200..300).contains(&resp.status) {
            if resp.header.get("Content-Type") == "application/json" {
                return out(match decode_ptr(&body, &ENDPOINT_ERROR) {
                    Ok(Some(r)) => Err(OpError::Go(GoError::leaf(Leaf::Endpoint {
                        code: r.str("code"),
                        message: r.str("message"),
                        status: resp.status,
                    }))),
                    Ok(None) => Err(OpError::Unsupported(godiag::crash::nil_dereference())),
                    Err(OpError::Go(g)) => {
                        Err(deser(format!("failed to decode error message, {g}")))
                    }
                    Err(u) => Err(u),
                });
            }
            // Go's string(body) keeps the bytes; text here: invalid bytes become U+FFFD.
            let text = String::from_utf8_lossy(&body).into_owned();
            return out(Err(OpError::Go(GoError::leaf(Leaf::Endpoint {
                code: String::new(),
                message: text,
                status: resp.status,
            }))));
        }
        out(match decode_ptr(&body, &OUTPUT) {
            Ok(Some(r)) => Ok(r),
            Ok(None) => Err(OpError::Unsupported(godiag::crash::nil_dereference())),
            Err(OpError::Go(g)) => Err(deser(format!("failed to deserialize json response, {g}"))),
            Err(u) => Err(u),
        })
    }
}

/// `time.Parse(time.RFC3339, s)` (a `time.Time` member under `encoding/json`) as Unix
/// nanoseconds, clamped to `i64` (years before 1678 or after 2262: the value only decides
/// whether credentials have expired); the error is Go's text.
pub fn parse_rfc3339(s: &str) -> Result<i64, String> {
    match gcpauth::gotime::parse_rfc3339(s) {
        Ok(t) => Ok(i64::try_from(t.0).unwrap_or(if t.0 < 0 { i64::MIN } else { i64::MAX })),
        Err(e) => Err(e.unwrap_or_default()),
    }
}

/// The instant of a `time.Time` member that decoding (`Ty::Time`) already accepted; `None`
/// when it was absent or null.
pub fn decoded_time(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    parse_rfc3339(s).ok()
}
