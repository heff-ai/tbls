//! Authentication helpers of go-sql-driver/mysql v1.10.1 (`auth.go`), in pure Rust
//! (RustCrypto `sha1`, `sha2`, `rsa`).

use rand_core::OsRng;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};
use schema_rs::{Error, Result};
use sha1::{Digest, Sha1};
use sha2::Sha256;

/// `scramblePassword` (mysql_native_password): `SHA1(password) XOR
/// SHA1(scramble + SHA1(SHA1(password)))`; nil for an empty password.
pub(crate) fn scramble_password(scramble: &[u8], password: &str) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha1::digest(password.as_bytes());
    let hash = Sha1::digest(stage1);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(hash);
    let mut out = h.finalize().to_vec();
    for (o, s) in out.iter_mut().zip(stage1.iter()) {
        *o ^= s;
    }
    out
}

/// `scrambleSHA256Password` (caching_sha2_password): `XOR(SHA256(password),
/// SHA256(SHA256(SHA256(password)), scramble))`; nil for an empty password.
pub(crate) fn scramble_sha256_password(scramble: &[u8], password: &str) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let message1 = Sha256::digest(password.as_bytes());
    let message1_hash = Sha256::digest(message1);
    let mut h = Sha256::new();
    h.update(message1_hash);
    h.update(scramble);
    let message2 = h.finalize();
    message1
        .iter()
        .zip(message2.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

/// `pem.Decode` + `x509.ParsePKIXPublicKey` of the key the server sends after a
/// caching_sha2_password public-key request.
pub(crate) fn parse_public_key(data: &[u8]) -> Result<RsaPublicKey> {
    let text = String::from_utf8_lossy(data);
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    let start = text
        .find(BEGIN)
        .ok_or_else(|| Error::Unsupported("server public key is not a PUBLIC KEY PEM".into()))?;
    let end = text[start..]
        .find(END)
        .map(|e| start + e + END.len())
        .ok_or_else(|| Error::Unsupported("server public key PEM is not terminated".into()))?;
    RsaPublicKey::from_public_key_pem(&text[start..end])
        .map_err(|e| Error::Unsupported(format!("server public key: {e}")))
}

/// `encryptPassword`: RSA-OAEP (SHA-1) of `password + "\0"` XORed with the seed.
pub(crate) fn encrypt_password(
    password: &str,
    seed: &[u8],
    pub_key: &RsaPublicKey,
) -> Result<Vec<u8>> {
    if seed.is_empty() {
        return Err(Error::Unsupported(
            "empty scramble for RSA password encryption".into(),
        ));
    }
    let mut plain: Vec<u8> = password.as_bytes().to_vec();
    plain.push(0);
    for (i, p) in plain.iter_mut().enumerate() {
        *p ^= seed[i % seed.len()];
    }
    pub_key
        .encrypt(&mut OsRng, Oaep::new::<Sha1>(), &plain)
        .map_err(|e| Error::Unsupported(format!("RSA-OAEP encryption: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Vectors from go-sql-driver/mysql v1.10.1 `auth_test.go`.
    #[test]
    fn scrambles_like_go() {
        let scramble = [
            10, 47, 74, 111, 75, 73, 34, 48, 88, 76, 114, 74, 37, 13, 3, 80, 82, 2, 23, 21,
        ];
        let native = [
            70, 114, 92, 94, 1, 38, 11, 116, 63, 114, 23, 101, 126, 103, 26, 95, 81, 17, 24, 21,
        ];
        assert_eq!(
            scramble_password(&native, "secret"),
            [
                53, 177, 140, 159, 251, 189, 127, 53, 109, 252, 172, 50, 211, 192, 240, 164, 26,
                48, 207, 45
            ]
        );
        assert_eq!(
            hex(&scramble_sha256_password(&scramble, "secret")),
            "f490e76f66d9d86665ce54d98c78d0acfe2fb0b08b423da807144873d30b312c"
        );
        assert_eq!(
            hex(&scramble_sha256_password(&scramble, "secret2")),
            "abc3934a012cf342e876071c8ee202de51785b430258a7a0138bc79c4d800bc6"
        );
        assert!(scramble_password(&scramble, "").is_empty());
        assert!(scramble_sha256_password(&scramble, "").is_empty());
    }
}
