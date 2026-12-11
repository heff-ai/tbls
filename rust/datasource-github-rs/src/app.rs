//! GitHub App authentication as go-github-client v90.0.24 `newHTTPClientUsingGitHubApp`
//! sets it up with `github.com/bradleyfalzon/ghinstallation/v2` v2.19.0 (pure Rust: RS256
//! from RustCrypto through `crates/gcpauth`'s key parser and signer).
//!
//! With no token, `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY` (go-github-client's
//! `repairKey`: one-line keys with spaces become PEM again) select it. The installation is
//! `GITHUB_APP_INSTALLATION_ID`, else the DSN repository's installation (`GET
//! repos/{owner}/{repo}/installation`, or `GET app/installations` pages for an owner
//! without repository) asked with the app JWT (`Authorization: Bearer`, `iss` = app ID,
//! `iat` = now - 30 s, `exp` = `iat` + 2 min) over `http.DefaultTransport`. Any failure up to
//! there is go-github-client's `no credentials found`.
//!
//! Requests then carry `Authorization: token <installation token>`: the token comes from `POST
//! {endpoint}/app/installations/{id}/access_tokens` (JWT bearer) and is fetched again once
//! its `expires_at` is less than a minute away, as ghinstallation does; its errors are
//! ghinstallation's (`could not refresh installation id N's token: ...`). The token is only
//! put in that header, never logged.
//!
//! Not reproduced (documented deviation): the `permissions` and `repositories` members of
//! the token response and the members of an installation other than `id` / `account.login`
//! are not type-checked (Go fails on malformed values there; GitHub never sends them).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gohttp::http::{Request, Transport};

use crate::Error;
use crate::client::{self, Auth, Client};

const ACCEPT_V3: &str = "application/vnd.github.v3+json";

/// The app ID and its RSA key (PEM, checked to parse).
pub struct AppKey {
    app_id: i64,
    key_pem: Vec<u8>,
}

impl AppKey {
    /// `jwt.ParseRSAPrivateKeyFromPEM`: the first PEM block, PKCS#1 or PKCS#8 RSA.
    fn parse(app_id: i64, key_pem: &[u8]) -> Option<AppKey> {
        gcpauth::keys::pem_decode(key_pem)?;
        gcpauth::keys::parse_rsa_key(key_pem).ok()?;
        Some(AppKey {
            app_id,
            key_pem: key_pem.to_vec(),
        })
    }

    /// `AppsTransport.RoundTrip`'s JWT (golang-jwt v4 `RegisteredClaims`, RS256).
    pub fn jwt(&self) -> Result<String, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let iat = now - 30;
        let exp = iat + 120;
        let header = r#"{"alg":"RS256","typ":"JWT"}"#;
        let claims = format!(r#"{{"iss":"{}","exp":{exp},"iat":{iat}}}"#, self.app_id);
        let signing = format!(
            "{}.{}",
            gcpauth::keys::b64url(header.as_bytes()),
            gcpauth::keys::b64url(claims.as_bytes())
        );
        let key = gcpauth::keys::parse_rsa_key(&self.key_pem)
            .map_err(|_| "could not parse private key".to_string())?;
        let sig = gcpauth::keys::sign_rs256(&key, signing.as_bytes())?;
        Ok(format!("{signing}.{}", gcpauth::keys::b64url(&sig)))
    }
}

/// ghinstallation's `accessToken`: the token and `expires_at` (`None`: the zero time).
#[derive(Clone, Default)]
struct AccessToken {
    token: String,
    expires_at: Option<(i64, i64)>,
}

/// ghinstallation's `Transport` state.
pub struct AppAuth {
    key: Arc<AppKey>,
    installation_id: i64,
    base_url: String,
    transport: Transport,
    token: Option<AccessToken>,
}

impl AppAuth {
    /// `Transport.Token(ctx)`: the installation token, refreshed when expired.
    pub fn token(&mut self) -> Result<String, Error> {
        let expired = match &self.token {
            None => true,
            Some(t) => match t.expires_at {
                None => true,
                Some((sec, nsec)) => {
                    // ExpiresAt.Add(-time.Minute).Before(time.Now())
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos());
                    let at = i128::from(sec - 60) * 1_000_000_000 + i128::from(nsec);
                    at < i128::try_from(now).unwrap_or(i128::MAX)
                }
            },
        };
        if expired {
            self.refresh().map_err(|e| match e {
                Error::Go(m) => Error::Go(format!(
                    "could not refresh installation id {}'s token: {m}",
                    self.installation_id
                )),
                other => other,
            })?;
        }
        match &self.token {
            Some(t) => Ok(t.token.clone()),
            // `t.token.Token` with a nil token (a `null` response): Go panics (D7).
            None => Err(Error::Unsupported(godiag::crash::nil_dereference())),
        }
    }

    /// `Transport.refreshToken`.
    fn refresh(&mut self) -> Result<(), Error> {
        let id = self.installation_id;
        let request_url = format!(
            "{}/app/installations/{id}/access_tokens",
            self.base_url.trim_end_matches('/')
        );
        let mut req = Request::new("POST", &request_url, None).map_err(|e| match e {
            gohttp::Error::Go(m) => Error::Go(format!("could not create request: {m}")),
            other => client::from_http(other),
        })?;
        req.header.set("Accept", ACCEPT_V3);
        // AppsTransport.RoundTrip
        let jwt = self
            .key
            .jwt()
            .map_err(|e| Error::Go(format!("could not sign jwt: {e}")))?;
        req.header.set("Authorization", &format!("Bearer {jwt}"));
        req.header.add("Accept", ACCEPT_V3);
        let resp = match self.transport.round_trip(&req) {
            Ok(r) => r,
            Err(gohttp::Error::Go(m)) => {
                return Err(Error::Go(format!(
                    "could not get access_tokens from GitHub API for installation ID {id}: {m}"
                )));
            }
            Err(e) => return Err(client::from_http(e)),
        };
        if resp.status_code / 100 != 2 {
            return Err(Error::Go(format!(
                "received non 2xx response status {} when fetching {}",
                gojson::quote::quote_str(&resp.status),
                req.url.string()
            )));
        }
        let (data, read_err) = client::read_decode_body(resp);
        self.token = decode_access_token(&data, read_err, self.token.take())?;
        Ok(())
    }
}

/// `json.NewDecoder(body).Decode(&t.token)` (`**accessToken`, decoding into the previous
/// token's struct): `None` for `null`.
fn decode_access_token(
    data: &[u8],
    read_err: Option<Error>,
    prev: Option<AccessToken>,
) -> Result<Option<AccessToken>, Error> {
    let (s, e) = match gojson::decoder_first_value(data) {
        Ok(r) => r,
        Err(m) => {
            if let Some(re) = read_err
                && (m == "EOF" || m == "unexpected EOF")
            {
                return Err(re);
            }
            return Err(Error::Go(m));
        }
    };
    let slice = data.get(s..e).unwrap_or_default();
    let node = gojson::parse(slice).map_err(Error::Go)?;
    let members = match node.kind {
        gojson::Kind::Null => return Ok(None),
        gojson::Kind::Object(m) => m,
        _ => {
            return Err(Error::Go(format!(
                "json: cannot unmarshal {} into Go value of type ghinstallation.accessToken",
                node.value_name()
            )));
        }
    };
    let mut tok = prev.unwrap_or_default();
    let mut saved: Option<Error> = None;
    for (k, v) in &members {
        let fk = crate::godecode::fold_name(k);
        if fk == "TOKEN" {
            match &v.kind {
                gojson::Kind::Null => {}
                gojson::Kind::String(t) => tok.token.clone_from(t),
                _ => {
                    saved.get_or_insert(Error::Go(format!(
                        "json: cannot unmarshal {} into Go struct field accessToken.{k} of type string",
                        v.value_name()
                    )));
                }
            }
        } else if fk == "EXPIRES_AT" {
            // time.Time.UnmarshalJSON: its error stops decoding.
            let raw = slice.get(v.start..v.end).unwrap_or_default();
            if raw == b"null" {
                continue;
            }
            let Some(inner) = raw
                .strip_prefix(b"\"")
                .and_then(|r| r.strip_suffix(b"\""))
                .filter(|_| raw.len() >= 2)
            else {
                return Err(saved.unwrap_or_else(|| {
                    Error::Go("Time.UnmarshalJSON: input is not a JSON string".into())
                }));
            };
            match tbls_expr::gotime::parse(b"2006-01-02T15:04:05Z07:00", inner) {
                Ok(t) => tok.expires_at = Some((t.unix(), t.nanosecond())),
                Err(m) => return Err(saved.unwrap_or(Error::Go(m))),
            }
        }
    }
    if let Some(e) = saved {
        return Err(e);
    }
    Ok(Some(tok))
}

/// `strconv.ParseInt(s, 10, 64)` (any error: `None`).
fn parse_int(s: &str) -> Option<i64> {
    crate::godecode::parse_int(s)
}

/// go-github-client's `repairKey`: `strings.NewReplacer(...)` applied twice (headers with
/// spaces become underscored, other spaces newlines, underscored headers spaced again).
pub(crate) fn repair_key(input: &str) -> String {
    const PAIRS: &[(&str, &str)] = &[
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN_OPENSSH_PRIVATE_KEY-----",
        ),
        (
            "-----END OPENSSH PRIVATE KEY-----",
            "-----END_OPENSSH_PRIVATE_KEY-----",
        ),
        (
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN_RSA_PRIVATE_KEY-----",
        ),
        (
            "-----END RSA PRIVATE KEY-----",
            "-----END_RSA_PRIVATE_KEY-----",
        ),
        (" ", "\n"),
        (
            "-----BEGIN_OPENSSH_PRIVATE_KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ),
        (
            "-----END_OPENSSH_PRIVATE_KEY-----",
            "-----END OPENSSH PRIVATE KEY-----",
        ),
        (
            "-----BEGIN_RSA_PRIVATE_KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
        ),
        (
            "-----END_RSA_PRIVATE_KEY-----",
            "-----END RSA PRIVATE KEY-----",
        ),
    ];
    // Replacer: left to right, the first old string (in argument order) matching at a
    // position wins; no overlaps.
    let replace = |s: &str| {
        let mut out = String::with_capacity(s.len());
        let mut i = 0;
        while i < s.len() {
            let rest = s.get(i..).unwrap_or_default();
            if let Some((old, new)) = PAIRS.iter().find(|(o, _)| rest.starts_with(o)) {
                out.push_str(new);
                i += old.len();
            } else {
                let c = rest.chars().next().unwrap_or('\0');
                out.push(c);
                i += c.len_utf8().max(1);
            }
        }
        out
    };
    replace(&replace(input))
}

/// The installation of `owner`/`repo` (`detectInstallationID`): `GET
/// repos/{owner}/{repo}/installation`, or the `app/installations` pages for an owner whose
/// account login matches. `None` for any failure.
fn detect_installation_id(key: &Arc<AppKey>, ep: &str, owner: &str, repo: &str) -> Option<i64> {
    let mut base = gohttp::url::parse(ep).ok()?;
    if !base.path.ends_with('/') {
        base.path.push('/');
    }
    let base = gohttp::url::parse(&base.string()).ok()?;
    let transport = Transport::default();
    let auth = Auth::AppJwt(key.clone());
    let c = Client::new(auth.clone(), base, None).ok()?;
    let get = |u: &str| -> Option<client::Sent> {
        let req = c.new_request(u, Client::accept_v3()).ok()?;
        let sent = client::plain_do(&transport, &auth, req).ok()?;
        let code = sent.status_code;
        ((200..=299).contains(&code) && sent.read_err.is_none()).then_some(sent)
    };
    let first_value = |data: &[u8]| -> Option<gojson::Node> {
        let (s, e) = gojson::decoder_first_value(data).ok()?;
        gojson::parse(data.get(s..e)?).ok()
    };
    if !repo.is_empty() {
        let sent = get(&format!("repos/{owner}/{repo}/installation"))?;
        let node = first_value(&sent.data)?;
        return installation_id(&node);
    }
    let mut page = 0i64;
    loop {
        let u = if page == 0 {
            "app/installations?per_page=1000".to_string()
        } else {
            format!("app/installations?page={page}&per_page=1000")
        };
        let sent = get(&u)?;
        let node = first_value(&sent.data)?;
        match &node.kind {
            gojson::Kind::Null => {}
            gojson::Kind::Array(items) => {
                for i in items {
                    if account_login(i)? == owner {
                        return installation_id(i);
                    }
                }
            }
            _ => return None,
        }
        let (next, last) = link_pages(sent.header.get("Link"));
        if next >= last {
            return None;
        }
        page = next;
    }
}

/// The member of `node` (an object) matching `name` as Go's case-insensitive matching does.
fn member<'a>(node: &'a gojson::Node, name: &str) -> Option<&'a gojson::Node> {
    let gojson::Kind::Object(m) = &node.kind else {
        return None;
    };
    let mut found = None;
    for (k, v) in m {
        if crate::godecode::fold_name(k) == crate::godecode::fold_name(name) {
            found = Some(v);
        }
    }
    found
}

/// `i.GetID()` of a decoded `*Installation` (`null`: 0); `None` when Go's decoding fails.
fn installation_id(node: &gojson::Node) -> Option<i64> {
    match &node.kind {
        gojson::Kind::Null => Some(0),
        gojson::Kind::Object(_) => match member(node, "id").map(|v| &v.kind) {
            None | Some(gojson::Kind::Null) => Some(0),
            Some(gojson::Kind::Number(n)) => parse_int(n),
            Some(_) => None,
        },
        _ => None,
    }
}

/// `i.GetAccount().GetLogin()`; `None` when Go's decoding fails.
fn account_login(node: &gojson::Node) -> Option<String> {
    match &node.kind {
        gojson::Kind::Null => Some(String::new()),
        gojson::Kind::Object(_) => match member(node, "account") {
            None => Some(String::new()),
            Some(a) => match &a.kind {
                gojson::Kind::Null => Some(String::new()),
                gojson::Kind::Object(_) => match member(a, "login").map(|l| &l.kind) {
                    None | Some(gojson::Kind::Null) => Some(String::new()),
                    Some(gojson::Kind::String(s)) => Some(s.clone()),
                    Some(_) => None,
                },
                _ => None,
            },
        },
        _ => None,
    }
}

/// go-github `populatePageValues`: (`NextPage`, `LastPage`) from a `Link` header.
fn link_pages(link: &str) -> (i64, i64) {
    let (mut next, mut last) = (0, 0);
    for l in link.split(',') {
        let segments: Vec<&str> = l.trim().split(';').collect();
        let [href, rels @ ..] = segments.as_slice() else {
            continue;
        };
        if rels.is_empty() || !href.starts_with('<') || !href.ends_with('>') {
            continue;
        }
        let Ok(u) = gohttp::url::parse(href.get(1..href.len() - 1).unwrap_or_default()) else {
            continue;
        };
        // url.Query(): parse errors are dropped with the values parsed so far.
        let q = gohttp::url::parse_query(&u.raw_query)
            .map(|(v, _)| v)
            .unwrap_or_default();
        let get = |k: &str| gohttp::url::values_get(&q, k).to_string();
        let (mut page, since) = (get("page"), get("since"));
        if page.is_empty()
            && get("before").is_empty()
            && get("after").is_empty()
            && since.is_empty()
        {
            continue;
        }
        if !since.is_empty() && page.is_empty() {
            page = since;
        }
        let atoi = |s: &str| parse_int(s).unwrap_or(0);
        for r in rels {
            match r.trim() {
                "rel=\"next\"" => next = atoi(&page),
                "rel=\"last\"" => last = atoi(&page),
                _ => {}
            }
        }
    }
    (next, last)
}

/// `newHTTPClientUsingGitHubApp(c, ep)` for the DSN's `owner`/`repo`: `None` is any error
/// (go-github-client then reports `no credentials found`).
pub fn new_app_auth(
    app_id: &str,
    installation: &str,
    private_key: &str,
    ep: &str,
    owner: &str,
    repo: &str,
) -> Option<AppAuth> {
    let app_id = parse_int(app_id)?;
    let key_pem = repair_key(private_key);
    let installation_id = if installation.is_empty() {
        // NewAppsTransport parses the key first.
        let key = Arc::new(AppKey::parse(app_id, key_pem.as_bytes())?);
        detect_installation_id(&key, ep, owner, repo)?
    } else {
        parse_int(installation)?
    };
    let key = Arc::new(AppKey::parse(app_id, key_pem.as_bytes())?);
    Some(AppAuth {
        key,
        installation_id,
        base_url: ep.to_string(),
        transport: Transport::default(),
        token: None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn repaired_keys() {
        let one_line = "-----BEGIN RSA PRIVATE KEY----- AAAA BBBB -----END RSA PRIVATE KEY-----";
        assert_eq!(
            repair_key(one_line),
            "-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB\n-----END RSA PRIVATE KEY-----"
        );
        // A PKCS#8 header is not in the table: its spaces become newlines too.
        assert_eq!(
            repair_key("-----BEGIN PRIVATE KEY----- A"),
            "-----BEGIN\nPRIVATE\nKEY-----\nA"
        );
    }

    #[test]
    fn links() {
        let l = r#"<https://api.github.com/app/installations?page=2&per_page=1000>; rel="next", <https://api.github.com/app/installations?page=5&per_page=1000>; rel="last""#;
        assert_eq!(link_pages(l), (2, 5));
        assert_eq!(link_pages(""), (0, 0));
    }

    #[test]
    fn access_tokens() {
        let t = decode_access_token(
            br#"{"token":"x","expires_at":"2030-01-01T00:00:00Z","permissions":{}}"#,
            None,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(t.token, "x");
        assert_eq!(t.expires_at, Some((1_893_456_000, 0)));
        assert!(decode_access_token(b"null", None, None).unwrap().is_none());
        assert_eq!(
            decode_access_token(br#"{"token":1}"#, None, None)
                .err()
                .unwrap(),
            Error::Go(
                "json: cannot unmarshal number into Go struct field accessToken.token of type string"
                    .into()
            )
        );
        assert_eq!(
            decode_access_token(br#"{"expires_at":5}"#, None, None)
                .err()
                .unwrap(),
            Error::Go("Time.UnmarshalJSON: input is not a JSON string".into())
        );
        assert_eq!(
            decode_access_token(b"", None, None).err().unwrap(),
            Error::Go("EOF".into())
        );
    }
}
