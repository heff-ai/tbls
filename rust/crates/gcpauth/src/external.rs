//! `cloud.google.com/go/auth` workload/workforce identity federation:
//! `external_account` (file and URL subject-token sources, STS token exchange, optional
//! service-account impersonation) and `external_account_authorized_user` (STS refresh).

use std::sync::{Arc, Mutex};

use base64::Engine;

use crate::authlib::{
    CLOUD_PLATFORM_SCOPE, DetectOptions, Impersonate, body_text, q, subject_from_json, unmarshal,
    wrap,
};
use crate::gojson::Rec;
use crate::http::{ClientProfile, HttpError, Request, Values};
use crate::structs::STS_TOKEN_RESPONSE;
use crate::token::{TResult, TokErr, Token, TokenProvider, auth_cache};
use crate::{Ctx, Result, go};

const BODY_LIMIT: usize = 1 << 20;

/// `secs` seconds after `now` as Go's `time.Now().Add(time.Duration(secs) * time.Second)`
/// computes it: the product wraps around as Go's int64 `Duration` does.
pub fn after_secs(ctx: &Ctx, secs: i64) -> Result<crate::gotime::Instant> {
    let d = secs.wrapping_mul(1_000_000_000);
    Ok(ctx.clock.now().add_nanos(i128::from(d)))
}

struct StsResponse {
    access_token: String,
    token_type: String,
    expires_in: i64,
    refresh_token: String,
}

/// `stsexchange.doRequest`.
fn sts_request(
    ctx: &Ctx,
    endpoint: &str,
    mut data: Values,
    client_id: &str,
    client_secret: &str,
) -> TResult<StsResponse> {
    let mut headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    // InjectAuthentication with StyleInHeader.
    if !client_id.is_empty() && !client_secret.is_empty() {
        let plain = format!("{client_id}:{client_secret}");
        headers.push((
            "Authorization".into(),
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(plain.as_bytes())
            ),
        ));
    }
    let _ = &mut data;
    let encoded = data.encode();
    headers.push(("Content-Length".into(), encoded.len().to_string()));
    let req = Request {
        method: "POST".into(),
        url: endpoint.to_string(),
        headers,
        body: Some(encoded.into_bytes()),
        profile: ClientProfile::AuthDefault,
        body_limit: Some(BODY_LIMIT),
    };
    let resp = match crate::internallog::round_trip_logged(ctx, &req, "sts token") {
        Ok(r) => r,
        Err(HttpError::NewRequest(t)) => {
            return Err(go(format!(
                "credentials: failed to properly build http request: {t}"
            ))
            .into());
        }
        Err(e) => {
            return Err(TokErr::transport(
                "credentials: invalid response from Secure Token Server: ",
                &e,
            ));
        }
    };
    let c = resp.status_code;
    if !(200..=300).contains(&c) {
        return Err(go(format!(
            "credentials: status code {c}: {}",
            body_text(&resp.body)?
        ))
        .into());
    }
    let r = unmarshal(&resp.body, &STS_TOKEN_RESPONSE).map_err(|e| {
        wrap(
            "credentials: failed to unmarshal response body from Secure Token Server: ",
            e,
        )
    })?;
    Ok(StsResponse {
        access_token: r.str("access_token"),
        token_type: r.str("token_type"),
        expires_in: r.int("expires_in"),
        refresh_token: r.str("refresh_token"),
    })
}

// ---- external_account_authorized_user -----------------------------------------------

struct AuthorizedUser {
    ctx: Ctx,
    client_id: String,
    client_secret: String,
    token_url: String,
    refresh_token: Mutex<String>,
}

pub fn handle_external_account_authorized_user(
    ctx: &Ctx,
    f: &Rec,
    _opts: &DetectOptions,
) -> Result<Arc<dyn TokenProvider>> {
    let (id, secret, rt, url) = (
        f.str("client_id"),
        f.str("client_secret"),
        f.str("refresh_token"),
        f.str("token_url"),
    );
    if id.is_empty() || secret.is_empty() || rt.is_empty() || url.is_empty() {
        return Err(go(
            "credentials: invalid external_account_authorized_user configuration",
        ));
    }
    let tp: Arc<dyn TokenProvider> = Arc::new(AuthorizedUser {
        ctx: ctx.clone(),
        client_id: id,
        client_secret: secret,
        token_url: url,
        refresh_token: Mutex::new(rt),
    });
    Ok(auth_cache(tp, ctx.clock.clone()))
}

impl TokenProvider for AuthorizedUser {
    fn token(&self) -> TResult<Token> {
        let mut rt = match self.refresh_token.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut data = Values::default();
        data.set("grant_type", "refresh_token");
        data.set("refresh_token", &rt);
        let r = sts_request(
            &self.ctx,
            &self.token_url,
            data,
            &self.client_id,
            &self.client_secret,
        )?;
        if r.expires_in < 0 {
            return Err(go("credentials: invalid expiry from security token service").into());
        }
        if !r.refresh_token.is_empty() {
            *rt = r.refresh_token;
        }
        Ok(Token {
            value: r.access_token,
            expiry: Some(after_secs(&self.ctx, r.expires_in)?),
            token_type: "Bearer".into(),
            token_source: String::new(),
        })
    }
}

// ---- external_account -----------------------------------------------------------------

enum Subject {
    Aws(Box<crate::awssubject::AwsSource>),
    X509(Box<crate::x509subject::X509Source>),
    Executable(Box<crate::execsubject::ExecSource>),
    File {
        path: String,
        format: Option<(String, String)>,
    },
    Url {
        url: String,
        headers: Vec<(String, String)>,
        format: Option<(String, String)>,
    },
}

/// Go `strings.TrimSpace`.
pub(crate) fn go_trim_space(s: &str) -> String {
    String::from_utf8_lossy(trim_space(s.as_bytes())).into_owned()
}

/// Go `bytes.TrimSpace` (ASCII and Unicode `White_Space`).
fn trim_space(b: &[u8]) -> &[u8] {
    fn space_at_start(b: &[u8]) -> usize {
        let (c, n) = crate::gojson::decode_rune(b);
        if n > 0 && is_go_space(c) && !(c == '\u{FFFD}' && n == 1) {
            n
        } else {
            0
        }
    }
    let mut s = b;
    loop {
        let n = space_at_start(s);
        if n == 0 {
            break;
        }
        s = s.get(n..).unwrap_or_default();
    }
    // From the end: try 1..=4 byte suffixes that decode as a full space rune.
    'outer: loop {
        for k in 1..=4usize.min(s.len()) {
            let tail = s.get(s.len() - k..).unwrap_or_default();
            let (c, n) = crate::gojson::decode_rune(tail);
            if n == k && is_go_space(c) && !(c == '\u{FFFD}' && n == 1) {
                s = s.get(..s.len() - k).unwrap_or_default();
                continue 'outer;
            }
        }
        break;
    }
    s
}

fn is_go_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

fn apply_format(raw: Vec<u8>, format: &Option<(String, String)>) -> Result<String> {
    // string(content): bytes that are not UTF-8 travel in the form body as their own
    // percent escapes in Go; the token text here keeps them as U+FFFD.
    let to_s = |b: Vec<u8>| -> Result<String> { Ok(String::from_utf8_lossy(&b).into_owned()) };
    match format {
        None => to_s(raw),
        Some((typ, field)) => match typ.as_str() {
            "json" => subject_from_json(&raw, field),
            "text" => to_s(raw),
            other => Err(go(format!(
                "credentials: invalid credential_source file format type: {other}"
            ))),
        },
    }
}

impl Subject {
    fn token(&self, ctx: &Ctx) -> TResult<String> {
        match self {
            Subject::Aws(a) => a.subject_token(ctx),
            Subject::Executable(e) => Ok(e.subject_token(ctx)?),
            Subject::X509(x) => Ok(x.subject_token(ctx)?),
            Subject::File { path, format } => {
                let b = match crate::gofs::read_file(path, Some(1 << 20)) {
                    Ok(b) => b,
                    Err(crate::gofs::FsError::Go(t)) if t.starts_with("open ") => {
                        return Err(go(format!(
                            "credentials: failed to open credential file {}: {t}",
                            q(path)?
                        ))
                        .into());
                    }
                    Err(crate::gofs::FsError::Go(t)) => {
                        return Err(go(format!(
                            "credentials: failed to read credential file: {t}"
                        ))
                        .into());
                    }
                };
                Ok(apply_format(trim_space(&b).to_vec(), format)?)
            }
            Subject::Url {
                url,
                headers,
                format,
            } => {
                let req = Request {
                    method: "GET".into(),
                    url: url.clone(),
                    headers: headers.clone(),
                    body: None,
                    profile: ClientProfile::AuthDefault,
                    body_limit: Some(BODY_LIMIT),
                };
                let resp =
                    match crate::internallog::round_trip_logged(ctx, &req, "url subject token") {
                        Ok(r) => r,
                        Err(HttpError::NewRequest(t)) => {
                            return Err(go(format!(
                                "credentials: HTTP request for URL-sourced credential failed: {t}"
                            ))
                            .into());
                        }
                        Err(e) => {
                            return Err(TokErr::transport(
                                "credentials: invalid response when retrieving subject token: ",
                                &e,
                            ));
                        }
                    };
                if !(200..300).contains(&resp.status_code) {
                    return Err(go(format!(
                        "credentials: status code {}: {}",
                        resp.status_code,
                        body_text(&resp.body)?
                    ))
                    .into());
                }
                Ok(apply_format(resp.body, format)?)
            }
        }
    }
}

/// Go `http.CanonicalHeaderKey` for header names made of token characters.
fn canonical_header_key(k: &str) -> Option<String> {
    if k.is_empty()
        || !k
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
    {
        return None;
    }
    let mut upper = true;
    Some(
        k.chars()
            .map(|c| {
                let o = if upper {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                };
                upper = c == '-';
                o
            })
            .collect(),
    )
}

struct Sts {
    ctx: Ctx,
    subject: Subject,
    audience: String,
    subject_token_type: String,
    token_url: String,
    scopes: Vec<String>,
    client_id: String,
    client_secret: String,
    workforce_pool_user_project: String,
}

impl TokenProvider for Sts {
    fn token(&self) -> TResult<Token> {
        let subject_token = self.subject.token(&self.ctx)?;
        let mut data = Values::default();
        data.set("audience", &self.audience);
        data.set(
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        );
        data.set(
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        );
        data.set("subject_token_type", &self.subject_token_type);
        data.set("subject_token", &subject_token);
        data.set("scope", &self.scopes.join(" "));
        if !self.workforce_pool_user_project.is_empty() && self.client_id.is_empty() {
            let mut o = String::from("{\"userProject\":");
            crate::gojson::append_string(&mut o, &self.workforce_pool_user_project);
            o.push('}');
            data.set("options", &o);
        }
        // ADR-019: Go adds `X-Goog-Api-Client: gl-go/<go version> auth/unknown
        // google-byoid-sdk source/<file|url|aws|executable> sa-impersonation/<bool>
        // config-lifetime/<bool>` (usage metrics describing the user's credential
        // configuration). The token exchange does not need it (RFC 8693; Google's STS
        // answers without it), so the port does not send it.
        let r = sts_request(
            &self.ctx,
            &self.token_url,
            data,
            &self.client_id,
            &self.client_secret,
        )?;
        if r.expires_in <= 0 {
            return Err(go("credentials: got invalid expiry from security token service").into());
        }
        Ok(Token {
            value: r.access_token,
            token_type: r.token_type,
            expiry: Some(after_secs(&self.ctx, r.expires_in)?),
            token_source: String::new(),
        })
    }
}

fn workforce_audience(aud: &str) -> bool {
    // regexp `//iam\.googleapis\.com/locations/[^/]+/workforcePools/` (unanchored).
    let needle = "//iam.googleapis.com/locations/";
    let mut start = 0;
    while let Some(i) = aud.get(start..).and_then(|s| s.find(needle)) {
        let rest = aud.get(start + i + needle.len()..).unwrap_or("");
        if let Some(slash) = rest.find('/')
            && slash > 0
            && rest
                .get(slash..)
                .is_some_and(|r| r.starts_with("/workforcePools/"))
        {
            return true;
        }
        start += i + 1;
    }
    false
}

/// `credentials.handleExternalAccount` + `externalaccount.NewTokenProvider`.
pub fn handle_external_account(
    ctx: &Ctx,
    f: &Rec,
    opts: &DetectOptions,
) -> Result<Arc<dyn TokenProvider>> {
    let audience = f.str("audience");
    let stt = f.str("subject_token_type");
    let wpup = f.str("workforce_pool_user_project");
    if audience.is_empty() {
        return Err(go("externalaccount: Audience must be set"));
    }
    if stt.is_empty() {
        return Err(go("externalaccount: Subject token type must be set"));
    }
    if !wpup.is_empty() && !workforce_audience(&audience) {
        return Err(go(
            "externalaccount: workforce_pool_user_project should not be set for non-workforce pool credentials",
        ));
    }
    let Some(cs) = f.rec("credential_source") else {
        return Err(go(
            "externalaccount: one of CredentialSource, SubjectTokenProvider, or AwsSecurityCredentialsProvider must be set",
        ));
    };
    let mut token_url = f.str("token_url");
    if token_url.is_empty() {
        token_url = "https://sts.googleapis.com/v1/token".into();
    }
    let format = cs
        .rec("format")
        .map(|fm| (fm.str("type"), fm.str("subject_token_field_name")));
    let env_id = cs.str("environment_id");
    let subject = if env_id.len() > 3 && env_id.starts_with("aws") {
        let v = env_id.get(3..).unwrap_or("");
        let d = v.strip_prefix(['+', '-']).unwrap_or(v);
        if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) {
            match v.parse::<i64>() {
                Ok(1) => Subject::Aws(Box::new(crate::awssubject::AwsSource {
                    region_url: cs.str("region_url"),
                    regional_cred_verification_url: cs.str("regional_cred_verification_url"),
                    cred_verification_url: cs.str("url"),
                    imdsv2_session_token_url: cs.str("imdsv2_session_token_url"),
                    target_resource: audience.clone(),
                })),
                Ok(n) => {
                    return Err(go(format!(
                        "credentials: aws version '{n}' is not supported in the current build"
                    )));
                }
                Err(_) => return Err(go("credentials: unable to parse credential source")),
            }
        } else {
            return Err(go("credentials: unable to parse credential source"));
        }
    } else if !cs.str("file").is_empty() {
        Subject::File {
            path: cs.str("file"),
            format,
        }
    } else if !cs.str("url").is_empty() {
        // req.Header.Add(key, val) for each map entry: Go's map order is random; the keys are
        // taken in sorted order (D8), names that are not tokens are kept as they are (the
        // transport then rejects them as Go's does).
        let mut entries = cs.map("headers").unwrap_or_default();
        entries.sort();
        let mut headers: Vec<(String, String)> = Vec::new();
        for (k, v) in entries {
            let ck = canonical_header_key(&k).unwrap_or(k);
            headers.push((ck, v));
        }
        headers.sort_by(|a, b| a.0.cmp(&b.0));
        Subject::Url {
            url: cs.str("url"),
            headers,
            format,
        }
    } else if let Some(ex) = cs.rec("executable") {
        if ex.str("command").is_empty() {
            return Err(go(
                "credentials: missing `command` field — executable command must be provided",
            ));
        }
        let t = ex.int("timeout_millis");
        if t != 0 && !(5000..=120_000).contains(&t) {
            return Err(go(
                "credentials: invalid `timeout_millis` field — executable timeout must be between 5 and 120 seconds",
            ));
        }
        Subject::Executable(Box::new(crate::execsubject::ExecSource {
            command: ex.str("command"),
            timeout_millis: t,
            output_file: ex.str("output_file"),
            audience: audience.clone(),
            subject_token_type: stt.clone(),
            impersonation_url: f.str("service_account_impersonation_url"),
        }))
    } else if let Some(c) = cs.rec("certificate") {
        let def = c.bool("use_default_certificate_config");
        let loc = c.str("certificate_config_location");
        if !def && loc.is_empty() {
            return Err(go(
                "credentials: \"certificate\" object must either specify a certificate_config_location or use_default_certificate_config should be true",
            ));
        }
        if def && !loc.is_empty() {
            return Err(go(
                "credentials: \"certificate\" object cannot specify both a certificate_config_location and use_default_certificate_config=true",
            ));
        }
        Subject::X509(Box::new(crate::x509subject::X509Source {
            trust_chain_path: c.str("trust_chain_path"),
            config_file_path: loc,
        }))
    } else {
        return Err(go("credentials: unable to parse credential source"));
    };
    // Options.client(): an X.509 source gets its own client presenting the workload
    // certificate (createX509Client) for the token exchange and the impersonation request.
    let ctx = &match &subject {
        // A client given in the options (the transports' mTLS client) is kept unless the
        // source names its own configuration.
        Subject::X509(x) if !(opts.custom_client && x.config_file_path.is_empty()) => {
            crate::http::WithClientCert::ctx(
                ctx,
                crate::x509subject::client_cert(ctx, &x.config_file_path)?,
            )
        }
        _ => ctx.clone(),
    };
    let imp_url = f.str("service_account_impersonation_url");
    let lifetime = f
        .rec("service_account_impersonation")
        .map(|r| r.int("token_lifetime_seconds"))
        .unwrap_or(0);
    let mut sts = Sts {
        ctx: ctx.clone(),
        subject,
        audience,
        subject_token_type: stt,
        token_url,
        scopes: opts.scopes.clone(),
        client_id: f.str("client_id"),
        client_secret: f.str("client_secret"),
        workforce_pool_user_project: wpup,
    };
    if imp_url.is_empty() {
        return Ok(auth_cache(Arc::new(sts), ctx.clock.clone()));
    }
    let scopes = opts.scopes.clone();
    sts.scopes = vec![CLOUD_PLATFORM_SCOPE.into()];
    let imp = Impersonate {
        ctx: ctx.clone(),
        url: imp_url,
        scopes,
        delegates: Vec::new(),
        tp: auth_cache(Arc::new(sts), ctx.clock.clone()),
        lifetime_secs: lifetime,
    };
    Ok(auth_cache(Arc::new(imp), ctx.clock.clone()))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(workforce_audience(
            "//iam.googleapis.com/locations/global/workforcePools/p/providers/x"
        ));
        assert!(!workforce_audience(
            "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p"
        ));
        assert_eq!(trim_space(b" \ttok\n\xc2\xa0"), b"tok");
        assert_eq!(
            canonical_header_key("metadata-flavor").as_deref(),
            Some("Metadata-Flavor")
        );
    }
}
