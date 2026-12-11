//! Key-pair authentication: the JWT this port signs verifies with the fixture key, and has
//! the header, claims and `iss` fingerprint of the JWT gosnowflake sent with the same key
//! (recorded in `tests/fixtures/expected/auth_jwt.json`, which also verifies).

use base64::Engine;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::Verifier;
use serde_json::Value;
use sha2::Sha256;

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn key_der() -> Vec<u8> {
    let b64 = std::fs::read_to_string(format!("{FIX}/jwt_key.pkcs8.b64url")).unwrap();
    base64::engine::general_purpose::URL_SAFE
        .decode(b64.trim())
        .unwrap()
}

/// (header, claims) after checking the RS256 signature.
fn verify(jwt: &str, der: &[u8]) -> (Value, Value) {
    let key = RsaPrivateKey::from_pkcs8_der(der).unwrap();
    let vk = VerifyingKey::<Sha256>::new(key.to_public_key());
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let sig = Signature::try_from(b64.decode(parts[2]).unwrap().as_slice()).unwrap();
    vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .expect("RS256 signature verifies");
    let h: Value = serde_json::from_slice(&b64.decode(parts[0]).unwrap()).unwrap();
    let c: Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
    (h, c)
}

#[test]
fn rust_jwt_verifies_and_matches_go() {
    let der = key_der();
    let now = 1_800_000_000;
    let token = drivers_snowflake_rs::jwt::prepare_jwt_token(
        &drivers_snowflake_rs::log::Logger::default(),
        &der,
        "myaccount",
        "tbls_user",
        now,
        60,
    )
    .unwrap();
    let (h, c) = verify(&token, &der);
    assert_eq!(h.to_string(), r#"{"alg":"RS256","typ":"JWT"}"#);
    assert_eq!(c["iat"], now);
    assert_eq!(c["exp"], now + 60);
    assert_eq!(c["nbf"], 1_444_478_400);
    assert_eq!(c["sub"], "MYACCOUNT.TBLS_USER");

    // Go's token, from the recorded login request.
    let exp: Value =
        serde_json::from_slice(&std::fs::read(format!("{FIX}/expected/auth_jwt.json")).unwrap())
            .unwrap();
    let login = exp["requests"][0]["body"].as_str().unwrap();
    let body: Value = serde_json::from_str(login).unwrap();
    let go_token = body["data"]["TOKEN"].as_str().unwrap();
    let (gh, gc) = verify(go_token, &der);
    assert_eq!(gh, h);
    assert_eq!(gc["iss"], c["iss"], "public key fingerprint");
    assert_eq!(gc["sub"], c["sub"]);
    assert_eq!(gc["nbf"], c["nbf"]);
    assert_eq!(
        gc["exp"].as_i64().unwrap() - gc["iat"].as_i64().unwrap(),
        60
    );
    // Same bytes for the same instant: RSASSA-PKCS1-v1_5 is deterministic.
    let iat = gc["iat"].as_i64().unwrap();
    let again = drivers_snowflake_rs::jwt::prepare_jwt_token(
        &drivers_snowflake_rs::log::Logger::default(),
        &der,
        "myaccount",
        "tbls_user",
        iat,
        60,
    )
    .unwrap();
    assert_eq!(again, go_token);
}
