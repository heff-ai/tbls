//! AWS Signature Version 4 for one JSON POST (what aws-sdk-go-v2's `v4.Signer.SignHTTP` puts in
//! the `Authorization` header), on RustCrypto `sha2` + `hmac`.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length; new_from_slice cannot fail for Hmac<Sha256>.
    match <Hmac<Sha256> as Mac>::new_from_slice(key) {
        Ok(mut m) => {
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        Err(_) => Vec::new(),
    }
}

/// Hex SHA-256 of the payload (`X-Amz-Content-Sha256` value / last canonical request line).
pub fn payload_hash(payload: &[u8]) -> String {
    hex(&Sha256::digest(payload))
}

/// `v4Internal.StripExcessSpaces`.
pub fn strip_excess_spaces(s: &str) -> String {
    let t = s.trim_end_matches(' ');
    let t = t.trim_start_matches(' ');
    if !t.contains("  ") {
        return t.to_string();
    }
    let mut out = String::with_capacity(t.len());
    let mut spaces = 0;
    for c in t.chars() {
        if c == ' ' {
            if spaces == 0 {
                out.push(c);
            }
            spaces += 1;
        } else {
            spaces = 0;
            out.push(c);
        }
    }
    out
}

/// Headers `v4.Signer` never signs.
const IGNORED: &[&str] = &[
    "Authorization",
    "User-Agent",
    "X-Amzn-Trace-Id",
    "Expect",
    "Transfer-Encoding",
];

/// What the signer signs.
pub struct SignInput<'a> {
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    /// `YYYYMMDD'T'HHMMSS'Z'`.
    pub amz_date: &'a str,
    pub method: &'a str,
    /// The escaped canonical URI.
    pub uri: &'a str,
    /// The canonical query string.
    pub query: &'a str,
    /// The request's headers (canonical keys, values) at signing time.
    pub headers: &'a [(String, Vec<String>)],
    pub host: &'a str,
    pub content_length: i64,
    pub payload_hash: &'a str,
}

/// `httpSigner.Build` for header signing: the `Authorization` header value.
pub fn authorization(i: &SignInput<'_>) -> String {
    let mut names: Vec<String> = vec!["host".into()];
    let mut signed: Vec<(String, Vec<String>)> = vec![("host".into(), vec![i.host.into()])];
    if i.content_length > 0 {
        names.push("content-length".into());
        signed.push(("content-length".into(), vec![i.content_length.to_string()]));
    }
    for (k, v) in i.headers {
        if IGNORED.contains(&k.as_str()) || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        let lk = k.to_ascii_lowercase();
        if let Some(e) = signed.iter_mut().find(|(n, _)| *n == lk) {
            e.1.extend(v.iter().cloned());
            continue;
        }
        names.push(lk.clone());
        signed.push((lk, v.clone()));
    }
    names.sort();
    let signed_headers = names.join(";");
    let mut canonical_headers = String::new();
    for n in &names {
        canonical_headers.push_str(n);
        canonical_headers.push(':');
        if n == "host" {
            canonical_headers.push_str(&strip_excess_spaces(i.host));
        } else if let Some((_, vs)) = signed.iter().find(|(k, _)| k == n) {
            let parts: Vec<String> = vs
                .iter()
                .map(|v| crate::ini::go_trim_space(&strip_excess_spaces(v)).to_string())
                .collect();
            canonical_headers.push_str(&parts.join(","));
        }
        canonical_headers.push('\n');
    }
    let canonical = [
        i.method,
        i.uri,
        i.query,
        &canonical_headers,
        &signed_headers,
        i.payload_hash,
    ]
    .join("\n");
    let date = i.amz_date.get(..8).unwrap_or(i.amz_date);
    let scope = format!("{date}/{}/{}/aws4_request", i.region, i.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        i.amz_date,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let k_date = hmac(
        format!("AWS4{}", i.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, i.region.as_bytes());
    let k_service = hmac(&k_region, i.service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex(&hmac(&k_signing, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        i.access_key_id
    )
}

/// `httpbinding.EscapePath(path, false)`.
pub fn escape_path(path: &str) -> String {
    let mut out = String::new();
    for &c in path.as_bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(c));
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// `v4Internal.EncodeQuery`: sorted `key=value` pairs, `url.QueryEscape` with `%20`.
pub fn encode_query(params: &[(String, String)]) -> String {
    let enc = |s: &str| gohttp::url::query_escape(s).replace('+', "%20");
    let mut p: Vec<(String, String)> = params.iter().map(|(k, v)| (enc(k), enc(v))).collect();
    p.sort();
    p.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// `YYYYMMDD'T'HHMMSS'Z'` for seconds since the Unix epoch (UTC).
pub fn amz_date(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(amz_date(951_782_400), "20000229T000000Z");
        assert_eq!(amz_date(4_107_542_399), "21000228T235959Z");
        assert_eq!(amz_date(4_107_542_400), "21000301T000000Z");
    }

    /// Signatures computed by aws-sdk-go-v2 v1.48.0's `v4.NewSigner().SignHTTP` for the same
    /// request (see drivers-dynamo-rs/tests/fixtures/generator/sigv4.go.txt).
    #[test]
    fn matches_go_signer() {
        let body = br#"{"TableName":"Forum"}"#;
        let h = |token: Option<&str>| {
            let mut v = vec![
                (
                    "Content-Type".to_string(),
                    vec!["application/x-amz-json-1.0".to_string()],
                ),
                (
                    "X-Amz-Date".to_string(),
                    vec!["20150830T123600Z".to_string()],
                ),
                (
                    "X-Amz-Target".to_string(),
                    vec!["DynamoDB_20120810.DescribeTable".to_string()],
                ),
            ];
            if let Some(t) = token {
                v.push(("X-Amz-Security-Token".to_string(), vec![t.to_string()]));
            }
            v
        };
        let hash = payload_hash(body);
        let sign = |headers: &[(String, Vec<String>)]| {
            authorization(&SignInput {
                access_key_id: "AKIDEXAMPLE",
                secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                region: "ap-northeast-1",
                service: "dynamodb",
                amz_date: "20150830T123600Z",
                method: "POST",
                uri: "/",
                query: "",
                headers,
                host: "localhost:18000",
                content_length: body.len() as i64,
                payload_hash: &hash,
            })
        };
        assert_eq!(sign(&h(None)), GO_SIGNATURE);
        assert_eq!(sign(&h(Some("session-token"))), GO_SIGNATURE_TOKEN);
    }

    #[test]
    fn helpers() {
        assert_eq!(strip_excess_spaces("  a  b   c "), "a b c");
        assert_eq!(escape_path("/a b/é"), "/a%20b/%C3%A9");
        assert_eq!(
            encode_query(&[
                ("role_name".into(), "a b+c".into()),
                ("account_id".into(), "1".into())
            ]),
            "account_id=1&role_name=a%20b%2Bc"
        );
    }

    const GO_SIGNATURE: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/ap-northeast-1/dynamodb/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-target, Signature=22c31d1b1fbd3cb81ac47a68e23c7524d32d6164c269c4c937c3fa118d8dc6ed";
    const GO_SIGNATURE_TOKEN: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/ap-northeast-1/dynamodb/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=123c18cbec7167e516a69fa651ad60f71a2236abe840aedd912aa8a7b6b966fa";
}
