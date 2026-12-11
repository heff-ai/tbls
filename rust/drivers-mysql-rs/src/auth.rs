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

/// `x509.ParsePKIXPublicKey(block.Bytes).(*rsa.PublicKey)` of a PEM block's bytes (the key
/// the server sends after a public-key request). A key Go would reject (with an x509 text) or
/// that is not RSA (Go panics on the type assertion) is `Unsupported`.
pub(crate) fn parse_pkix_rsa(der: &[u8]) -> Result<RsaPublicKey> {
    RsaPublicKey::from_public_key_der(der)
        .map_err(|e| Error::Unsupported(format!("server public key: {e}")))
}

/// `pwHash`: the pre-4.1 password hash.
fn pw_hash(password: &[u8]) -> [u32; 2] {
    let mut add: u32 = 7;
    let mut r = [1_345_345_333u32, 0x1234_5671];
    for &c in password {
        if c == b' ' || c == b'\t' {
            continue;
        }
        let tmp = u32::from(c);
        r[0] ^= ((r[0] & 63).wrapping_add(add))
            .wrapping_mul(tmp)
            .wrapping_add(r[0] << 8);
        r[1] = r[1].wrapping_add((r[1] << 8) ^ r[0]);
        add = add.wrapping_add(tmp);
    }
    [r[0] & 0x7FFF_FFFF, r[1] & 0x7FFF_FFFF]
}

/// `scrambleOldPassword` (mysql_old_password, pre-4.1).
pub(crate) fn scramble_old_password(scramble: &[u8], password: &str) -> Vec<u8> {
    const MAX: u32 = 0x3FFF_FFFF;
    let scramble = &scramble[..scramble.len().min(8)];
    let hp = pw_hash(password.as_bytes());
    let hs = pw_hash(scramble);
    let (mut s1, mut s2) = ((hp[0] ^ hs[0]) % MAX, (hp[1] ^ hs[1]) % MAX);
    let mut next = || {
        s1 = (s1.wrapping_mul(3).wrapping_add(s2)) % MAX;
        s2 = (s1.wrapping_add(s2).wrapping_add(33)) % MAX;
        (u64::from(s1) * 31 / u64::from(MAX)) as u8
    };
    let mut out = [0u8; 8];
    for o in out.iter_mut() {
        *o = next().wrapping_add(64);
    }
    let mask = next();
    for o in out.iter_mut() {
        *o ^= mask;
    }
    out.to_vec()
}

/// `authEd25519` (MariaDB `client_ed25519`): an Ed25519 signature of the scramble with the
/// key derived from SHA-512(password).
pub(crate) fn auth_ed25519(scramble: &[u8], password: &str) -> Vec<u8> {
    use curve25519_dalek::{EdwardsPoint, Scalar, scalar::clamp_integer};
    use sha2::Sha512;
    let h = Sha512::digest(password.as_bytes());
    let mut lo = [0u8; 32];
    lo.copy_from_slice(&h[..32]);
    let s = Scalar::from_bytes_mod_order(clamp_integer(lo));
    let a = EdwardsPoint::mul_base(&s).compress().to_bytes();
    let wide = |parts: &[&[u8]]| {
        let mut d = Sha512::new();
        for p in parts {
            d.update(p);
        }
        let mut w = [0u8; 64];
        w.copy_from_slice(&d.finalize());
        Scalar::from_bytes_mod_order_wide(&w)
    };
    let r = wide(&[&h[32..], scramble]);
    let rp = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let k = wide(&[&rp, &a, scramble]);
    let sig = k * s + r;
    let mut out = rp.to_vec();
    out.extend_from_slice(sig.as_bytes());
    out
}

/// `encryptPassword`: RSA-OAEP (SHA-1) of `password + "\0"` XORed with the seed.
pub(crate) fn encrypt_password(
    password: &str,
    seed: &[u8],
    pub_key: &RsaPublicKey,
) -> Result<Vec<u8>> {
    if seed.is_empty() {
        // `seed[i%sLen]` with sLen 0: Go panics (ADR-024).
        return Err(Error::Unsupported(godiag::crash::panic(
            "runtime error: integer divide by zero",
        )));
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
        let old = [9, 8, 7, 6, 5, 4, 3, 2];
        for (p, want) in [
            (" pass", "47575c5a435b4251"),
            ("pass ", "47575c5a435b4251"),
            ("123\t456", "575c47505b5b5559"),
            ("C0mpl!ca ted#PASS123", "5d5d554849584a45"),
        ] {
            assert_eq!(hex(&scramble_old_password(&old, p)), want, "{p:?}");
        }
        // auth_test.go TestEd25519Auth
        assert_eq!(
            auth_ed25519(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "foobar"),
            [
                232, 61, 201, 63, 67, 63, 51, 53, 86, 73, 238, 35, 170, 117, 146, 214, 26, 17, 35,
                9, 8, 132, 245, 141, 48, 99, 66, 58, 36, 228, 48, 84, 115, 254, 187, 168, 88, 162,
                249, 57, 35, 85, 79, 238, 167, 106, 68, 117, 56, 135, 171, 47, 20, 14, 133, 79, 15,
                229, 124, 160, 176, 100, 138, 14
            ]
        );
        assert!(scramble_sha256_password(&scramble, "").is_empty());
    }
}
