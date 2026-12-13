//! Authentication helpers of go-sql-driver/mysql v1.10.1 (`auth.go`), in pure Rust
//! (RustCrypto `sha1`, `sha2`, `rsa`).

use rand_core::{OsRng, RngCore};
use rsa::BigUint;
use rsa::pkcs1::der::Decode;
use schema_rs::{Error, Result};
use sha1::{Digest, Sha1};
use sha2::Sha256;

/// An RSA public key as Go's `*rsa.PublicKey` holds it (any size Go accepts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RsaPublicKey {
    n: BigUint,
    e: BigUint,
}

/// A Go panic (ADR-024): recorded for the front door, carried up as `Unsupported`.
fn crash(v: &str) -> Error {
    Error::Unsupported(godiag::crash::panic(v))
}

/// `scramblePassword` (mysql_native_password): `SHA1(password) XOR
/// SHA1(scramble + SHA1(SHA1(password)))`; nil for an empty password.
pub(crate) fn scramble_password(scramble: &[u8], password: &str) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Ok(Vec::new());
    }
    if crate::gobytes::fips140_only() {
        // `crypt.Sum(nil)` of crypto/sha1 under GODEBUG=fips140=only.
        return Err(crash(
            "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode",
        ));
    }
    let stage1 = Sha1::digest(crate::gobytes::wire(password));
    let hash = Sha1::digest(stage1);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(hash);
    let mut out = h.finalize().to_vec();
    for (o, s) in out.iter_mut().zip(stage1.iter()) {
        *o ^= s;
    }
    Ok(out)
}

/// `scrambleSHA256Password` (caching_sha2_password): `XOR(SHA256(password),
/// SHA256(SHA256(SHA256(password)), scramble))`; nil for an empty password.
pub(crate) fn scramble_sha256_password(scramble: &[u8], password: &str) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let message1 = Sha256::digest(crate::gobytes::wire(password));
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
/// the server sends after a public-key request): x509's errors for keys it rejects, Go's
/// type-assertion panic for a key that is not RSA (ADR-024).
pub(crate) fn parse_pkix_rsa(der: &[u8]) -> Result<RsaPublicKey> {
    use rsa::pkcs8::spki::SubjectPublicKeyInfoRef;
    let go = |t: &str| Error::Go(t.to_string());
    let spki = match SubjectPublicKeyInfoRef::from_der(der) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), rsa::pkcs1::der::ErrorKind::TrailingData { .. }) => {
            return Err(go("x509: trailing data after ASN.1 of public-key"));
        }
        Err(e) => {
            if rsa::pkcs1::RsaPublicKey::from_der(der).is_ok() {
                return Err(go(
                    "x509: failed to parse public key (use ParsePKCS1PublicKey instead for this key format)",
                ));
            }
            return Err(Error::Go(format!("asn1: structure error: {e}")));
        }
    };
    let key = spki.subject_public_key.raw_bytes();
    let not_rsa = |t: &str| {
        crash(&format!(
            "interface conversion: interface {{}} is {t}, not *rsa.PublicKey"
        ))
    };
    match spki.algorithm.oid.to_string().as_str() {
        "1.2.840.113549.1.1.1" => {
            if spki.algorithm.parameters.is_none() {
                return Err(go("x509: RSA key missing NULL parameters"));
            }
            let k = rsa::pkcs1::RsaPublicKey::from_der(key)
                .map_err(|_| go("x509: invalid RSA public key"))?;
            let n = BigUint::from_bytes_be(k.modulus.as_bytes());
            let e = BigUint::from_bytes_be(k.public_exponent.as_bytes());
            if n == BigUint::from(0u8) {
                return Err(go("x509: RSA modulus is not a positive number"));
            }
            if e == BigUint::from(0u8) {
                return Err(go("x509: RSA public exponent is not a positive number"));
            }
            Ok(RsaPublicKey { n, e })
        }
        "1.2.840.10045.2.1" => Err(not_rsa("*ecdsa.PublicKey")),
        "1.3.101.112" if key.len() != 32 => Err(go("x509: wrong Ed25519 public key size")),
        "1.3.101.112" => Err(not_rsa("ed25519.PublicKey")),
        "1.3.101.110" => Err(not_rsa("*ecdh.PublicKey")),
        "1.2.840.10040.4.1" => Err(not_rsa("*dsa.PublicKey")),
        _ => Err(go("x509: unknown public key algorithm")),
    }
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
    let hp = pw_hash(&crate::gobytes::wire(password));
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
    let h = Sha512::digest(crate::gobytes::wire(password));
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

/// `encryptPassword`: RSA-OAEP (SHA-1) of `password + "\0"` XORed with the seed, with the
/// checks of Go's `rsa.EncryptOAEP` and their texts.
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
    let mut plain: Vec<u8> = schema_rs::gostr::unescape(password).into_owned();
    plain.push(0);
    for (i, p) in plain.iter_mut().enumerate() {
        *p ^= seed[i % seed.len()];
    }
    encrypt_oaep_sha1(pub_key, &plain).map_err(Error::Go)
}

/// Go `rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, msg, nil)`.
fn encrypt_oaep_sha1(pub_key: &RsaPublicKey, msg: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let bits = pub_key.n.bits();
    let e = &pub_key.e;
    let one = BigUint::from(1u8);
    // checkPublicKeySize
    if bits < 1024 {
        return Err(format!(
            "crypto/rsa: {bits}-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)"
        ));
    }
    let e_odd = e % BigUint::from(2u8) == one;
    if crate::gobytes::fips140_only() {
        // checkFIPS140OnlyPublicKey, then the hash (SHA-1 is not approved).
        if bits < 2048 {
            return Err("crypto/rsa: use of keys smaller than 2048 bits is not allowed in FIPS 140-only mode".into());
        }
        if bits % 2 == 1 {
            return Err(
                "crypto/rsa: use of keys with odd size is not allowed in FIPS 140-only mode".into(),
            );
        }
        if *e <= BigUint::from(1u32 << 16) {
            return Err(
                "crypto/rsa: use of public exponent <= 2¹⁶ is not allowed in FIPS 140-only mode"
                    .into(),
            );
        }
        if !e_odd {
            return Err(
                "crypto/rsa: use of even public exponent is not allowed in FIPS 140-only mode"
                    .into(),
            );
        }
        return Err("crypto/rsa: use of hash functions other than SHA-2 or SHA-3 is not allowed in FIPS 140-only mode".into());
    }
    // checkPublicKey
    if &pub_key.n % BigUint::from(2u8) != one {
        return Err("crypto/rsa: public modulus is even".into());
    }
    if *e < BigUint::from(2u8) {
        return Err("crypto/rsa: public exponent too small or negative".into());
    }
    if !e_odd {
        return Err("crypto/rsa: public exponent is even".into());
    }
    if *e > BigUint::from((1u64 << 31) - 1) {
        return Err("crypto/rsa: public exponent too large".into());
    }
    let k = bits.div_ceil(8);
    let h_len = 20;
    if msg.len() + 2 * h_len + 2 > k {
        return Err("crypto/rsa: message too long for RSA key size".into());
    }
    // EME-OAEP encoding (label empty).
    let l_hash = Sha1::digest(b"");
    let mut db = vec![0u8; k - h_len - 1];
    db[..h_len].copy_from_slice(&l_hash);
    let n_db = db.len();
    db[n_db - msg.len() - 1] = 1;
    db[n_db - msg.len()..].copy_from_slice(msg);
    let mut seed = vec![0u8; h_len];
    OsRng.fill_bytes(&mut seed);
    let mgf1 = |seed: &[u8], len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(len + h_len);
        let mut counter = 0u32;
        while out.len() < len {
            let mut h = Sha1::new();
            h.update(seed);
            h.update(counter.to_be_bytes());
            out.extend_from_slice(&h.finalize());
            counter += 1;
        }
        out.truncate(len);
        out
    };
    for (d, m) in db.iter_mut().zip(mgf1(&seed, n_db)) {
        *d ^= m;
    }
    for (s, m) in seed.iter_mut().zip(mgf1(&db, h_len)) {
        *s ^= m;
    }
    let mut em = Vec::with_capacity(k);
    em.push(0);
    em.extend_from_slice(&seed);
    em.extend_from_slice(&db);
    let c = BigUint::from_bytes_be(&em)
        .modpow(e, &pub_key.n)
        .to_bytes_be();
    let mut out = vec![0u8; k - c.len()];
    out.extend_from_slice(&c);
    Ok(out)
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
            scramble_password(&native, "secret").unwrap(),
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
        assert!(scramble_password(&scramble, "").unwrap().is_empty());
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

    /// RSA-OAEP (SHA-1) as Go's `rsa.EncryptOAEP`: the server can decrypt it; Go's checks.
    #[test]
    fn oaep_like_go() {
        use rsa::traits::PublicKeyParts;
        let key = rsa::RsaPrivateKey::new(&mut OsRng, 1024).expect("key");
        let pk = RsaPublicKey {
            n: key.n().clone(),
            e: key.e().clone(),
        };
        let seed = b"0123456789abcdefghij";
        let c = encrypt_password("secret", seed, &pk).expect("encrypt");
        let plain = key.decrypt(rsa::Oaep::new::<Sha1>(), &c).expect("decrypt");
        let mut want = b"secret\0".to_vec();
        for (i, p) in want.iter_mut().enumerate() {
            *p ^= seed[i % seed.len()];
        }
        assert_eq!(plain, want);
        let long = "x".repeat(200);
        assert_eq!(
            encrypt_password(&long, seed, &pk),
            Err(Error::Go(
                "crypto/rsa: message too long for RSA key size".into()
            ))
        );
        let small = rsa::RsaPrivateKey::new(&mut OsRng, 512).expect("key");
        let pk = RsaPublicKey {
            n: small.n().clone(),
            e: small.e().clone(),
        };
        assert_eq!(
            encrypt_password("p", seed, &pk),
            Err(Error::Go("crypto/rsa: 512-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)".into()))
        );
    }

    /// `x509.ParsePKIXPublicKey` + `.(*rsa.PublicKey)`: RSA keys parse, other key types are
    /// Go's type-assertion panic, garbage is an error.
    #[test]
    fn pkix_keys_like_go() {
        use rsa::pkcs8::EncodePublicKey;
        let key = rsa::RsaPrivateKey::new(&mut OsRng, 1024).expect("key");
        let der = rsa::RsaPublicKey::from(&key)
            .to_public_key_der()
            .expect("der");
        assert!(parse_pkix_rsa(der.as_bytes()).is_ok());
        // An Ed25519 SubjectPublicKeyInfo.
        let mut ed = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        ed.extend_from_slice(&[7u8; 32]);
        match parse_pkix_rsa(&ed) {
            Err(Error::Unsupported(r)) => assert!(r.contains(
                "interface conversion: interface {} is ed25519.PublicKey, not *rsa.PublicKey"
            )),
            other => panic!("{other:?}"),
        }
        assert!(matches!(parse_pkix_rsa(b"\x30\x00"), Err(Error::Go(_))));
    }
}
