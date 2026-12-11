//! Key-pair authentication (`SNOWFLAKE_JWT`): gosnowflake `prepareJWTToken` with
//! golang-jwt v5 `SigningMethodRS256`, on RustCrypto `rsa` (pure Rust).

use base64::Engine;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey, PrivateKeyInfo};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};

use crate::config::extract_account_name;
use crate::errors::{ERR_CODE_PRIVATE_KEY_PARSE_ERROR, Error, Result, SnowflakeError};
use crate::gojson::JsonWriter;

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

fn parse_error() -> Error {
    SnowflakeError::new(
        ERR_CODE_PRIVATE_KEY_PARSE_ERROR,
        "Error decoding private key using PKCS8.",
    )
    .into()
}

/// gosnowflake `ParsePKCS8PrivateKey`: `x509.ParsePKCS8PrivateKey` followed by a
/// `.(*rsa.PrivateKey)` assertion (which panics for other key types).
pub fn parse_pkcs8_rsa(der: &[u8]) -> Result<RsaPrivateKey> {
    let info = PrivateKeyInfo::try_from(der).map_err(|_| parse_error())?;
    let oid = info.algorithm.oid.to_string();
    if oid != RSA_ENCRYPTION {
        return match oid.as_str() {
            // Keys x509 parses into other types: gosnowflake's `.(*rsa.PrivateKey)`
            // assertion panics (D7).
            "1.2.840.10045.2.1" | "1.3.101.112" | "1.3.101.110" => {
                let t = match oid.as_str() {
                    "1.2.840.10045.2.1" => "*ecdsa.PrivateKey",
                    "1.3.101.112" => "ed25519.PrivateKey",
                    _ => "*ecdh.PrivateKey",
                };
                Err(Error::Unsupported(godiag::crash::panic(format!(
                    "interface conversion: interface {{}} is {t}, not *rsa.PrivateKey"
                ))))
            }
            _ => Err(parse_error()),
        };
    }
    if der.len() != info_len(der) {
        // x509: trailing data after the PKCS#8 structure.
        return Err(parse_error());
    }
    let key = RsaPrivateKey::from_pkcs8_der(der).map_err(|_| parse_error())?;
    if key.validate().is_err() {
        return Err(parse_error());
    }
    Ok(key)
}

/// The length of the outer DER SEQUENCE (to detect trailing bytes).
fn info_len(der: &[u8]) -> usize {
    let Some(&first_len) = der.get(1) else {
        return 0;
    };
    if first_len < 0x80 {
        return 2 + first_len as usize;
    }
    let n = (first_len & 0x7f) as usize;
    let mut len = 0usize;
    for i in 0..n {
        let Some(&b) = der.get(2 + i) else {
            return 0;
        };
        len = (len << 8) | b as usize;
    }
    2 + n + len
}

/// The parse check `ParseDSN` runs on `privateKey`.
pub fn check_pkcs8_rsa(der: &[u8]) -> Result<()> {
    parse_pkcs8_rsa(der).map(|_| ())
}

/// gosnowflake `prepareJWTToken`, at Unix time `now` (seconds).
pub fn prepare_jwt_token(
    lg: &crate::log::Logger,
    der: &[u8],
    account: &str,
    user: &str,
    now: i64,
    expire_secs: i64,
) -> Result<String> {
    lg.debug(
        "auth.go:590",
        "preparing JWT for keypair authentication",
        None,
    );
    let key = parse_pkcs8_rsa(der)?;
    // x509.MarshalPKIXPublicKey of an RSA key cannot fail.
    let pub_der = key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| crate::errors::internal(format!("MarshalPKIXPublicKey: {e}")))?;
    let hash = Sha256::digest(pub_der.as_bytes());
    let account_name = extract_account_name(account);
    let user_name = user.to_uppercase();
    let fingerprint = base64::engine::general_purpose::STANDARD.encode(hash);
    let iss = format!("{account_name}.{user_name}.SHA256:{fingerprint}");
    let sub = format!("{account_name}.{user_name}");

    // jwt.MapClaims marshals as a Go map: keys sorted.
    let mut w = JsonWriter::new();
    w.begin_object();
    w.key("exp");
    w.raw(&(now + expire_secs).to_string());
    w.key("iat");
    w.raw(&now.to_string());
    w.key("iss");
    w.string(&iss);
    w.key("nbf");
    w.raw("1444478400");
    w.key("sub");
    w.string(&sub);
    w.end_object();
    let claims = w.finish();

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let signing_input = format!(
        "{}.{}",
        b64.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        b64.encode(claims.as_bytes())
    );
    let bits = key.n().bits();
    if bits < 1024 {
        // crypto/rsa's checkKeySize (golang-jwt returns its error).
        return Err(crate::errors::go(format!(
            "crypto/rsa: {bits}-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)"
        )));
    }
    let signer = SigningKey::<Sha256>::new(key);
    // PKCS#1 v1.5 signing with a validated key of >= 1024 bits cannot fail.
    let sig = signer
        .try_sign(signing_input.as_bytes())
        .map_err(|e| crate::errors::internal(format!("RS256 signing: {e}")))?;
    lg.debug(
        "auth.go:616",
        &format!(
            "successfully generated JWT with following claims: map[exp:{} iat:{now} iss:{iss} nbf:1444478400 sub:{sub}]",
            now + expire_secs
        ),
        None,
    );
    Ok(format!("{signing_input}.{}", b64.encode(sig.to_bytes())))
}
