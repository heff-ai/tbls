//! `cloud.google.com/go/auth/credentials/internal/externalaccount`'s AWS subject token
//! provider (`environment_id: aws1`): AWS credentials from the environment or the EC2
//! metadata server (IMDSv2 session token when configured), the region from the environment
//! or the metadata server, and a SigV4-signed `GetCallerIdentity` request that is not sent
//! but serialized (URL-encoded JSON) as the subject token for the STS exchange.

use sha2::{Digest, Sha256};

use crate::Ctx;
use crate::authlib::body_text;
use crate::http::{ClientProfile, Request};
use crate::token::{TResult, TokErr};

const DEFAULT_REGIONAL_URL: &str =
    "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15";
const BODY_LIMIT: usize = 1 << 20;

/// The `credential_source` of an `aws1` external account.
#[derive(Clone, Debug)]
pub struct AwsSource {
    pub region_url: String,
    pub regional_cred_verification_url: String,
    pub cred_verification_url: String,
    pub imdsv2_session_token_url: String,
    pub target_resource: String,
}

struct Creds {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// HMAC-SHA256 (RFC 2104).
fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > 64 {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut h = Sha256::new();
    h.update(&ipad);
    h.update(data);
    let inner = h.finalize();
    let mut h = Sha256::new();
    h.update(&opad);
    h.update(inner);
    h.finalize().to_vec()
}

/// `internal.DoRequest(client, req)`: the status and the body (at most 1 MiB).
fn get(
    ctx: &Ctx,
    method: &str,
    url: &str,
    headers: &[(String, String)],
) -> TResult<(u16, Vec<u8>)> {
    let req = Request {
        method: method.into(),
        url: url.into(),
        headers: headers.to_vec(),
        body: None,
        profile: ClientProfile::AuthDefault,
        body_limit: Some(BODY_LIMIT),
    };
    match ctx.http.round_trip(&req) {
        Ok(r) => Ok((r.status_code, r.body)),
        Err(e) => Err(TokErr::transport("", &e)),
    }
}

impl AwsSource {
    fn env(ctx: &Ctx, k: &str) -> String {
        ctx.env.get(k)
    }

    fn region_from_env(ctx: &Ctx) -> bool {
        !Self::env(ctx, "AWS_REGION").is_empty() || !Self::env(ctx, "AWS_DEFAULT_REGION").is_empty()
    }

    fn creds_from_env(ctx: &Ctx) -> bool {
        !Self::env(ctx, "AWS_ACCESS_KEY_ID").is_empty()
            && !Self::env(ctx, "AWS_SECRET_ACCESS_KEY").is_empty()
    }

    /// `awsSubjectProvider.subjectToken`.
    pub fn subject_token(&self, ctx: &Ctx) -> TResult<String> {
        let regional = if self.regional_cred_verification_url.is_empty() {
            DEFAULT_REGIONAL_URL.to_string()
        } else {
            self.regional_cred_verification_url.clone()
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        if !Self::region_from_env(ctx) || !Self::creds_from_env(ctx) {
            let t = self.session_token(ctx)?;
            if !t.is_empty() {
                headers.push(("X-Aws-Ec2-Metadata-Token".into(), t));
            }
        }
        let creds = self.security_credentials(ctx, &headers)?;
        let region = self.region(ctx, &headers)?;
        let url = regional.replacen("{region}", &region, 1);
        let mut u = match gourl(&url) {
            Some(u) => u,
            None => {
                return Err(crate::go(format!(
                    "parse {}: invalid URL",
                    crate::goquote::quote_str(&url)
                ))
                .into());
            }
        };
        let mut hdrs: Vec<(String, String)> = Vec::new();
        if !self.target_resource.is_empty() {
            hdrs.push((
                "X-Goog-Cloud-Target-Resource".into(),
                self.target_resource.clone(),
            ));
        }
        let now = ctx.clock.now();
        let (date, long) = aws_times(now.unix());
        hdrs.push(("Host".into(), u.host.clone()));
        if !creds.session_token.is_empty() {
            hdrs.push(("X-Amz-Security-Token".into(), creds.session_token.clone()));
        }
        hdrs.push(("X-Amz-Date".into(), long.clone()));
        // canonicalHeaders: lower-cased names, sorted.
        let mut lower: Vec<(String, String)> = hdrs
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        lower.sort();
        let columns = lower
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let data: String = lower.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let service = u.host.split('.').next().unwrap_or_default().to_string();
        let scope = format!("{date}/{region}/{service}/aws4_request");
        let path = if u.escaped_path.is_empty() {
            "/".to_string()
        } else {
            path_clean(&u.escaped_path)
        };
        let canonical = format!(
            "POST\n{path}\n{}\n{data}\n{columns}\n{}",
            canonical_query(&u.raw_query),
            hex(&Sha256::digest(b""))
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{long}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let mut key = format!("AWS4{}", creds.secret_access_key).into_bytes();
        for input in [
            date.as_str(),
            region.as_str(),
            service.as_str(),
            "aws4_request",
            to_sign.as_str(),
        ] {
            key = hmac_sha256(&key, input.as_bytes());
        }
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={columns}, Signature={}",
            creds.access_key_id,
            hex(&key)
        );
        hdrs.push(("Authorization".into(), auth));
        // The request's headers, sorted by key then value, as {key, value} objects.
        hdrs.sort();
        let mut out = String::from("{\"url\":");
        crate::gojson::append_string(&mut out, &u.full);
        out.push_str(",\"method\":\"POST\",\"headers\":[");
        for (i, (k, v)) in hdrs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"key\":");
            crate::gojson::append_string(&mut out, k);
            out.push_str(",\"value\":");
            crate::gojson::append_string(&mut out, v);
            out.push('}');
        }
        out.push_str("]}");
        u.raw_query.clear();
        Ok(crate::http::query_escape(&out))
    }

    /// `getAWSSessionToken`.
    fn session_token(&self, ctx: &Ctx) -> TResult<String> {
        if self.imdsv2_session_token_url.is_empty() {
            return Ok(String::new());
        }
        let (code, body) = get(
            ctx,
            "PUT",
            &self.imdsv2_session_token_url,
            &[("X-Aws-Ec2-Metadata-Token-Ttl-Seconds".into(), "300".into())],
        )?;
        if code != 200 {
            return Err(crate::go(format!(
                "credentials: unable to retrieve AWS session token: {}",
                body_text(&body)?
            ))
            .into());
        }
        Ok(body_text(&body)?)
    }

    /// `getRegion`.
    fn region(&self, ctx: &Ctx, headers: &[(String, String)]) -> TResult<String> {
        if Self::region_from_env(ctx) {
            let r = Self::env(ctx, "AWS_REGION");
            if !r.is_empty() {
                return Ok(r);
            }
            return Ok(Self::env(ctx, "AWS_DEFAULT_REGION"));
        }
        if self.region_url.is_empty() {
            return Err(crate::go("credentials: unable to determine AWS region").into());
        }
        let (code, body) = get(ctx, "GET", &self.region_url, headers)?;
        if code != 200 {
            return Err(crate::go(format!(
                "credentials: unable to retrieve AWS region - {}",
                body_text(&body)?
            ))
            .into());
        }
        // body[:len-1]: the availability zone without its letter.
        let b = body.get(..body.len().saturating_sub(1)).unwrap_or_default();
        Ok(body_text(b)?)
    }

    /// `getSecurityCredentials`.
    fn security_credentials(&self, ctx: &Ctx, headers: &[(String, String)]) -> TResult<Creds> {
        if Self::creds_from_env(ctx) {
            return Ok(Creds {
                access_key_id: Self::env(ctx, "AWS_ACCESS_KEY_ID"),
                secret_access_key: Self::env(ctx, "AWS_SECRET_ACCESS_KEY"),
                session_token: Self::env(ctx, "AWS_SESSION_TOKEN"),
            });
        }
        if self.cred_verification_url.is_empty() {
            return Err(crate::go(
                "credentials: unable to determine the AWS metadata server security credentials endpoint",
            )
            .into());
        }
        let (code, body) = get(ctx, "GET", &self.cred_verification_url, headers)?;
        if code != 200 {
            return Err(crate::go(format!(
                "credentials: unable to retrieve AWS role name - {}",
                body_text(&body)?
            ))
            .into());
        }
        let role = body_text(&body)?;
        let (code, body) = get(
            ctx,
            "GET",
            &format!("{}/{role}", self.cred_verification_url),
            headers,
        )?;
        if code != 200 {
            return Err(crate::go(format!(
                "credentials: unable to retrieve AWS security credentials - {}",
                body_text(&body)?
            ))
            .into());
        }
        let r =
            crate::gojson::unmarshal_struct_ptr(&body, &crate::structs::AWS_SECURITY_CREDENTIALS)
                .map_err(crate::authlib::decode_err)?;
        let c = Creds {
            access_key_id: r.str("AccessKeyID"),
            secret_access_key: r.str("SecretAccessKey"),
            session_token: r.str("Token"),
        };
        if c.access_key_id.is_empty() {
            return Err(crate::go("credentials: missing AccessKeyId credential").into());
        }
        if c.secret_access_key.is_empty() {
            return Err(crate::go("credentials: missing SecretAccessKey credential").into());
        }
        Ok(c)
    }
}

/// The parts of `url.Parse` the signer uses.
struct GoUrl {
    full: String,
    host: String,
    escaped_path: String,
    raw_query: String,
}

/// `url.Parse` for the absolute `https://host/path?query` URLs of a regional STS endpoint
/// (`URL.String()` of such a URL is the input).
fn gourl(s: &str) -> Option<GoUrl> {
    let (scheme, rest) = s.split_once("://")?;
    if scheme.is_empty() {
        return None;
    }
    let (rest, _frag) = rest.split_once('#').unwrap_or((rest, ""));
    let (hostpath, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (host, path) = match hostpath.find('/') {
        Some(i) => (&hostpath[..i], &hostpath[i..]),
        None => (hostpath, ""),
    };
    Some(GoUrl {
        full: s.split_once('#').map_or(s, |(a, _)| a).to_string(),
        host: host.to_string(),
        escaped_path: path.to_string(),
        raw_query: query.to_string(),
    })
}

/// `canonicalQuery`: `req.URL.Query()` with each key's values sorted, `Encode()`d.
fn canonical_query(raw: &str) -> String {
    let (vals, _) = crate::http::parse_query(raw);
    let mut pairs: Vec<(String, Vec<String>)> = vals.0;
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (k, mut vs) in pairs {
        vs.sort();
        for v in vs {
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(&crate::http::query_escape(&k));
            out.push('=');
            out.push_str(&crate::http::query_escape(&v));
        }
    }
    out
}

/// `path.Clean`.
fn path_clean(p: &str) -> String {
    let rooted = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            s => out.push(s),
        }
    }
    let body = out.join("/");
    if rooted {
        format!("/{body}")
    } else if body.is_empty() {
        ".".into()
    } else {
        body
    }
}

/// `20060102` and `20060102T150405Z` of a Unix time (UTC).
fn aws_times(secs: i64) -> (String, String) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let date = format!("{y:04}{m:02}{d:02}");
    let long = format!(
        "{date}T{:02}{:02}{:02}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    );
    (date, long)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn hmac_and_dates() {
        // RFC 4231 test case 2.
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            aws_times(1_700_000_000),
            ("20231114".to_string(), "20231114T221320Z".to_string())
        );
        assert_eq!(path_clean("/a/../b/./c"), "/b/c");
        assert_eq!(
            canonical_query("Version=2011-06-15&Action=GetCallerIdentity"),
            "Action=GetCallerIdentity&Version=2011-06-15"
        );
    }

    /// The SigV4 example of the AWS documentation (GetCallerIdentity is shaped the same way):
    /// signing key derivation for 20150830 / us-east-1 / iam.
    #[test]
    fn signing_key_derivation() {
        let secret = format!("{}{}", "wJalrXUtnFEMI/K7MDENG", "+bPxRfiCYEXAMPLEKEY");
        let mut key = format!("AWS4{secret}").into_bytes();
        for input in ["20150830", "us-east-1", "iam", "aws4_request"] {
            key = hmac_sha256(&key, input.as_bytes());
        }
        assert_eq!(
            hex(&key),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }
}
