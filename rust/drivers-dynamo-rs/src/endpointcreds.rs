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
            ty: Ty::Raw,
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
    Err(OpError::Unsupported(m.into()))
}

/// `json.NewDecoder(r).Decode(&p)` with `p` a nil `*T`: `Ok(None)` for `null`.
fn decode_ptr(body: &[u8], def: &'static StructDef) -> Result<Option<gojson::Rec>, OpError> {
    let (s, e) = gojson::decoder_first_value(body).map_err(|t| {
        if t == gojson::UNSUPPORTED_SYNTAX {
            OpError::Unsupported("a JSON syntax error text that is not reproduced".into())
        } else {
            OpError::Go(GoError::text(t))
        }
    })?;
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
            return unsupported("not a container credentials provider");
        };
        // endpointcreds builds its own default BuildableClient: no custom CA bundle.
        let http = HttpClient::new(&cfg.sources_env, None, "legacy")
            .map_err(|e| OpError::Unsupported(e.to_string()))?;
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
                Ok(b) => String::from_utf8(b)
                    .map_err(|_| OpError::Unsupported("a token file that is not UTF-8".into()))?,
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
        let exp = match rec.raw("Expiration") {
            None => None,
            Some(raw) => {
                let node = gojson::parse_valid(&raw);
                match node.kind {
                    Kind::Null => None,
                    Kind::String(s) => match parse_rfc3339(&s) {
                        Some(n) => Some(n),
                        None => {
                            return unsupported(format!(
                                "an Expiration Go's time.Time may reject ({s})"
                            ));
                        }
                    },
                    _ => return unsupported("a non-string Expiration (time.Time.UnmarshalJSON)"),
                }
            }
        };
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
        let body = match resp.body {
            Ok(b) => b,
            Err(BodyErr::Go(t)) | Err(BodyErr::Unsupported(t)) => {
                return out(unsupported(format!(
                    "a container credentials body read error ({t})"
                )));
            }
        };
        let deser = |t: String| OpError::Go(GoError::text(t).wrap(Layer::Deserialization));
        if !(200..300).contains(&resp.status) {
            if resp.header.get("Content-Type") == "application/json" {
                return out(match decode_ptr(&body, &ENDPOINT_ERROR) {
                    Ok(Some(r)) => Err(OpError::Go(GoError::leaf(Leaf::Endpoint {
                        code: r.str("code"),
                        message: r.str("message"),
                        status: resp.status,
                    }))),
                    Ok(None) => unsupported("a null error document (Go dereferences nil)"),
                    Err(OpError::Go(g)) => {
                        Err(deser(format!("failed to decode error message, {g}")))
                    }
                    Err(u) => Err(u),
                });
            }
            let Ok(text) = String::from_utf8(body) else {
                return out(unsupported("an error body that is not UTF-8"));
            };
            return out(Err(OpError::Go(GoError::leaf(Leaf::Endpoint {
                code: String::new(),
                message: text,
                status: resp.status,
            }))));
        }
        out(match decode_ptr(&body, &OUTPUT) {
            Ok(Some(r)) => Ok(r),
            Ok(None) => unsupported("a null credentials document (Go dereferences nil)"),
            Err(OpError::Go(g)) => Err(deser(format!("failed to deserialize json response, {g}"))),
            Err(u) => Err(u),
        })
    }
}

/// `time.Time.UnmarshalJSON` of an RFC 3339 string (a zone is required).
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    if !(s.ends_with('Z')
        || s.len() > 6
            && s.as_bytes()
                .get(s.len() - 6)
                .is_some_and(|c| *c == b'+' || *c == b'-'))
    {
        return None;
    }
    crate::xml::parse_date_time(s)
}
