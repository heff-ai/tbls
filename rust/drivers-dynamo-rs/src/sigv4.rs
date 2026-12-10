//! AWS Signature Version 4 for one JSON POST (what aws-sdk-go-v2's `v4.Signer.SignHTTP` puts in
//! the `Authorization` header), on RustCrypto `sha2` + `hmac`.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// Static credentials (`aws.Credentials` from the environment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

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

/// `v4` header value normalization: trim, collapse runs of spaces.
fn canonical_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The `Authorization` header value for a request.
///
/// `headers` are the headers to sign (name, value); `amz_date` is `YYYYMMDD'T'HHMMSS'Z'`;
/// `query` is the canonical query string (empty here).
#[allow(clippy::too_many_arguments)]
pub fn authorization(
    creds: &Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
) -> String {
    let mut hs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), canonical_value(v)))
        .collect();
    hs.sort();
    let signed: Vec<&str> = hs.iter().map(|(k, _)| k.as_str()).collect();
    let signed = signed.join(";");
    let mut canonical = format!("{method}\n{path}\n{query}\n");
    for (k, v) in &hs {
        canonical.push_str(k);
        canonical.push(':');
        canonical.push_str(v);
        canonical.push('\n');
    }
    canonical.push('\n');
    canonical.push_str(&signed);
    canonical.push('\n');
    canonical.push_str(payload_hash);
    let date = amz_date.get(..8).unwrap_or(amz_date);
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let k_date = hmac(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex(&hmac(&k_signing, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        creds.access_key_id
    )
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
    /// request (see tests/fixtures/generator/sigv4.go.txt).
    #[test]
    fn matches_go_signer() {
        let creds = Credentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: None,
        };
        let body = br#"{"TableName":"Forum"}"#;
        let h = |token: Option<&str>| {
            let mut v = vec![
                ("Content-Length".to_string(), body.len().to_string()),
                (
                    "Content-Type".to_string(),
                    "application/x-amz-json-1.0".to_string(),
                ),
                ("Host".to_string(), "localhost:18000".to_string()),
                ("X-Amz-Date".to_string(), "20150830T123600Z".to_string()),
                (
                    "X-Amz-Target".to_string(),
                    "DynamoDB_20120810.DescribeTable".to_string(),
                ),
            ];
            if let Some(t) = token {
                v.push(("X-Amz-Security-Token".to_string(), t.to_string()));
            }
            v
        };
        let got = authorization(
            &creds,
            "ap-northeast-1",
            "dynamodb",
            "20150830T123600Z",
            "POST",
            "/",
            "",
            &h(None),
            &payload_hash(body),
        );
        assert_eq!(got, GO_SIGNATURE);
        let creds = Credentials {
            session_token: Some("session-token".to_string()),
            ..creds
        };
        let got = authorization(
            &creds,
            "ap-northeast-1",
            "dynamodb",
            "20150830T123600Z",
            "POST",
            "/",
            "",
            &h(Some("session-token")),
            &payload_hash(body),
        );
        assert_eq!(got, GO_SIGNATURE_TOKEN);
    }

    const GO_SIGNATURE: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/ap-northeast-1/dynamodb/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-target, Signature=22c31d1b1fbd3cb81ac47a68e23c7524d32d6164c269c4c937c3fa118d8dc6ed";
    const GO_SIGNATURE_TOKEN: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/ap-northeast-1/dynamodb/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=123c18cbec7167e516a69fa651ad60f71a2236abe840aedd912aa8a7b6b966fa";
}
