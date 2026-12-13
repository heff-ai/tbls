//! Encrypted client private keys (`tlsCertificateKeyFilePassword`), as mongo-go-driver
//! v1.17.10's `addClientCertFromBytes` decrypts them:
//!
//! - a PEM block with a `DEK-Info` header: Go 1.27.3's `x509.DecryptPEMBlock` (RFC 1423:
//!   DES-CBC, DES-EDE3-CBC, AES-128/192/256-CBC, the MD5 `EVP_BytesToKey` derivation, its
//!   padding check and texts, `encoding/hex` errors);
//! - a block whose type contains `ENCRYPTED PRIVATE KEY`: `github.com/youmark/pkcs8`
//!   (`ParsePKCS8PrivateKey` with a password: PBES2 with PBKDF2 (HMAC-SHA1 / HMAC-SHA256) or
//!   scrypt, DES-EDE3-CBC and AES-CBC (the AES-GCM OIDs too, which it decrypts as CBC), its
//!   texts), then `x509.ParsePKCS8PrivateKey` on the plaintext (any failure is
//!   `pkcs8: incorrect password`) and `x509.MarshalPKCS8PrivateKey` of the key.
//!
//! All RustCrypto (aes, des, md-5, hmac, sha1, sha2, p224/p256/p384/p521, crypto-bigint), pure
//! Rust. Every key type Go 1.27's `x509.ParsePKCS8PrivateKey` reads (RSA with any number of
//! primes, ECDSA P-224/P-256/P-384/P-521, Ed25519, X25519, seed-only ML-DSA) is re-marshaled
//! as Go does; `tls.X509KeyPair` (gohttp) then judges it. Inputs on which Go panics (a PBES2
//! IV of the wrong size, ciphertext that is not a whole number of blocks) record Go's panic
//! (`godiag`, first line, exit 2).

use aes::cipher::{Block, BlockCipherDecrypt, KeyInit};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use schema_rs::{Error, Result};

use crate::goasn1::{self, Explicit, Fields, write};

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// The block ciphers both code paths use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Des,
    TripleDes,
    Aes128,
    Aes192,
    Aes256,
}

impl Cipher {
    fn key_size(self) -> usize {
        match self {
            Cipher::Des => 8,
            Cipher::TripleDes | Cipher::Aes192 => 24,
            Cipher::Aes128 => 16,
            Cipher::Aes256 => 32,
        }
    }

    fn block_size(self) -> usize {
        match self {
            Cipher::Des | Cipher::TripleDes => 8,
            _ => 16,
        }
    }

    /// CBC decryption of whole blocks (`cipher.NewCBCDecrypter(...).CryptBlocks`); the
    /// callers checked the IV and data lengths.
    fn cbc_decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        fn run<C: BlockCipherDecrypt + KeyInit>(
            key: &[u8],
            iv: &[u8],
            data: &[u8],
        ) -> Result<Vec<u8>> {
            // The key is derived at the cipher's key size and every chunk is a whole block
            // (the callers check the IV and data lengths): these errors cannot occur.
            let c =
                C::new_from_slice(key).map_err(|_| go("internal error: block cipher key size"))?;
            let bs = iv.len();
            let mut out = Vec::with_capacity(data.len());
            let mut prev = iv.to_vec();
            for chunk in data.chunks(bs) {
                let mut b = Block::<C>::try_from(chunk)
                    .map_err(|_| go("internal error: block cipher block size"))?;
                c.decrypt_block(&mut b);
                out.extend(b.iter().zip(&prev).map(|(x, p)| x ^ p));
                prev = chunk.to_vec();
            }
            Ok(out)
        }
        match self {
            Cipher::Des => run::<des::Des>(key, iv, data),
            Cipher::TripleDes => run::<des::TdesEde3>(key, iv, data),
            Cipher::Aes128 => run::<aes::Aes128>(key, iv, data),
            Cipher::Aes192 => run::<aes::Aes192>(key, iv, data),
            Cipher::Aes256 => run::<aes::Aes256>(key, iv, data),
        }
    }
}

/// `%#U` of a byte as a rune (`encoding/hex.InvalidByteError`): the character is shown
/// when `unicode.IsPrint` (ASCII graphic and space; from U+00A1 on, except the soft hyphen).
fn hex_invalid_byte(b: u8) -> Result<Error> {
    let printable = (0x20..0x7f).contains(&b) || (b >= 0xa1 && b != 0xad);
    Ok(go(if printable {
        format!("encoding/hex: invalid byte: U+{b:04X} '{}'", char::from(b))
    } else {
        format!("encoding/hex: invalid byte: U+{b:04X}")
    }))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `hex.DecodeString`.
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let src = s.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 2);
    let mut j = 0;
    while j + 1 < src.len() {
        let (p, q) = (src[j], src[j + 1]);
        let a = hex_val(p)
            .ok_or(())
            .or_else(|()| Err(hex_invalid_byte(p)?))?;
        let b = hex_val(q)
            .ok_or(())
            .or_else(|()| Err(hex_invalid_byte(q)?))?;
        out.push(a << 4 | b);
        j += 2;
    }
    if src.len() % 2 == 1 {
        if hex_val(src[j]).is_none() {
            return Err(hex_invalid_byte(src[j])?);
        }
        return Err(go("encoding/hex: odd length hex string"));
    }
    Ok(out)
}

/// `x509.DecryptPEMBlock(b, password)` for a block whose `DEK-Info` header is `dek`.
pub fn decrypt_pem_block(dek: &str, data: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    let Some((mode, hex_iv)) = dek.split_once(',') else {
        return Err(go("x509: malformed DEK-Info header"));
    };
    let ciph = match mode {
        "DES-CBC" => Cipher::Des,
        "DES-EDE3-CBC" => Cipher::TripleDes,
        "AES-128-CBC" => Cipher::Aes128,
        "AES-192-CBC" => Cipher::Aes192,
        "AES-256-CBC" => Cipher::Aes256,
        _ => return Err(go("x509: unknown encryption mode")),
    };
    let iv = hex_decode(hex_iv)?;
    let bs = ciph.block_size();
    if iv.len() != bs {
        return Err(go("x509: incorrect IV size"));
    }
    // rfc1423Algo.deriveKey: EVP_BytesToKey with MD5, one iteration, salt = iv[:8].
    let mut key = Vec::with_capacity(ciph.key_size());
    let mut digest: Vec<u8> = Vec::new();
    while key.len() < ciph.key_size() {
        let mut h = Md5::new();
        h.update(&digest);
        h.update(password);
        h.update(&iv[..8]);
        digest = h.finalize().to_vec();
        key.extend_from_slice(&digest);
    }
    key.truncate(ciph.key_size());
    if !data.len().is_multiple_of(bs) {
        return Err(go(
            "x509: encrypted PEM data is not a multiple of the block size",
        ));
    }
    let plain = ciph.cbc_decrypt(&key, &iv, data)?;
    let dlen = plain.len();
    if dlen == 0 || dlen % bs != 0 {
        return Err(go("x509: invalid padding"));
    }
    let last = usize::from(plain[dlen - 1]);
    let incorrect = || go("x509: decryption password incorrect");
    if dlen < last || last == 0 || last > bs {
        return Err(incorrect());
    }
    if plain[dlen - last..].iter().any(|&v| usize::from(v) != last) {
        return Err(incorrect());
    }
    Ok(plain[..dlen - last].to_vec())
}

const OID_PBES2: &[u32] = &[1, 2, 840, 113549, 1, 5, 13];
const OID_PBKDF2: &[u32] = &[1, 2, 840, 113549, 1, 5, 12];
const OID_SCRYPT: &[u32] = &[1, 3, 6, 1, 4, 1, 11591, 4, 11];
const OID_HMAC_SHA1: &[u32] = &[1, 2, 840, 113549, 2, 7];
const OID_HMAC_SHA256: &[u32] = &[1, 2, 840, 113549, 2, 9];

/// youmark/pkcs8's cipher registry (the GCM OIDs map to CBC there).
fn pkcs8_cipher(oid: &[u32]) -> Option<Cipher> {
    Some(match oid {
        [1, 2, 840, 113549, 3, 7] => Cipher::TripleDes,
        [2, 16, 840, 1, 101, 3, 4, 1, 2 | 6] => Cipher::Aes128,
        [2, 16, 840, 1, 101, 3, 4, 1, 22 | 26] => Cipher::Aes192,
        [2, 16, 840, 1, 101, 3, 4, 1, 42 | 46] => Cipher::Aes256,
        _ => return None,
    })
}

/// The two PRFs youmark/pkcs8 knows (and scrypt's HMAC-SHA256).
#[derive(Debug, Clone, Copy)]
enum Prf {
    Sha1,
    Sha256,
}

impl Prf {
    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac + hmac::digest::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = <M as hmac::digest::KeyInit>::new_from_slice(key)
                .unwrap_or_else(|_| <M as hmac::digest::KeyInit>::new(&Default::default()));
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        }
        match self {
            Prf::Sha1 => run::<Hmac<sha1::Sha1>>(key, parts),
            Prf::Sha256 => run::<Hmac<sha2::Sha256>>(key, parts),
        }
    }
}

/// PBKDF2 (RFC 8018) as Go's `crypto/pbkdf2.Key` (an iteration count below 1 runs one
/// iteration).
fn pbkdf2(prf: Prf, password: &[u8], salt: &[u8], iter: i64, key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len);
    let mut block: u32 = 1;
    while out.len() < key_len {
        let mut u = prf.hmac(password, &[salt, &block.to_be_bytes()]);
        let mut t = u.clone();
        let mut n: i64 = 2;
        while n <= iter {
            u = prf.hmac(password, &[&u]);
            for (x, y) in t.iter_mut().zip(&u) {
                *x ^= y;
            }
            n += 1;
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(key_len);
    out
}

/// scrypt (RFC 7914) as `golang.org/x/crypto/scrypt.Key` v0.58.0, with its parameter checks.
fn scrypt(password: &[u8], salt: &[u8], n: i64, r: i64, p: i64, key_len: usize) -> Result<Vec<u8>> {
    if n <= 1 || n & (n - 1) != 0 {
        return Err(go("scrypt: N must be > 1 and a power of 2"));
    }
    if r <= 0 || p <= 0 {
        return Err(go("scrypt: parameters must be > 0"));
    }
    const MAX_INT: i64 = i64::MAX;
    if (r as u64).wrapping_mul(p as u64) >= 1 << 30
        || r > MAX_INT / 128 / p
        || r > MAX_INT / 256
        || n > MAX_INT / 128 / r
    {
        return Err(go("scrypt: parameters are too large"));
    }
    // 128*r*N bytes of memory, as in Go; when the system cannot give them, Go dies with
    // `fatal error: runtime: out of memory` and the port reports the same text.
    let oom = || go("runtime: out of memory");
    let (Ok(n), Ok(r), Ok(p)) = (usize::try_from(n), usize::try_from(r), usize::try_from(p)) else {
        return Err(oom());
    };
    let words = n
        .checked_mul(r)
        .and_then(|x| x.checked_mul(32))
        .ok_or_else(oom)?;
    let blen = p
        .checked_mul(r)
        .and_then(|x| x.checked_mul(128))
        .ok_or_else(oom)?;
    let mut v: Vec<u32> = Vec::new();
    v.try_reserve_exact(words).map_err(|_| oom())?;
    v.resize(words, 0);
    let mut b = pbkdf2(Prf::Sha256, password, salt, 1, blen);
    let mut xy = vec![0u32; 64 * r];
    for i in 0..p {
        smix(
            &mut b[i * 128 * r..(i + 1) * 128 * r],
            r,
            n,
            &mut v,
            &mut xy,
        );
    }
    Ok(pbkdf2(Prf::Sha256, password, &b, 1, key_len))
}

fn salsa_xor(tmp: &mut [u32; 16], input: &[u32], out: &mut [u32]) {
    for (t, i) in tmp.iter_mut().zip(input) {
        *t ^= i;
    }
    let w = *tmp;
    let mut x = w;
    for _ in 0..4 {
        macro_rules! qr {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {
                x[$b] ^= x[$a].wrapping_add(x[$d]).rotate_left(7);
                x[$c] ^= x[$b].wrapping_add(x[$a]).rotate_left(9);
                x[$d] ^= x[$c].wrapping_add(x[$b]).rotate_left(13);
                x[$a] ^= x[$d].wrapping_add(x[$c]).rotate_left(18);
            };
        }
        qr!(0, 4, 8, 12);
        qr!(5, 9, 13, 1);
        qr!(10, 14, 2, 6);
        qr!(15, 3, 7, 11);
        qr!(0, 1, 2, 3);
        qr!(5, 6, 7, 4);
        qr!(10, 11, 8, 9);
        qr!(15, 12, 13, 14);
    }
    for i in 0..16 {
        x[i] = x[i].wrapping_add(w[i]);
        out[i] = x[i];
        tmp[i] = x[i];
    }
}

fn block_mix(tmp: &mut [u32; 16], input: &[u32], out: &mut [u32], r: usize) {
    tmp.copy_from_slice(&input[(2 * r - 1) * 16..2 * r * 16]);
    for i in (0..2 * r).step_by(2) {
        salsa_xor(
            tmp,
            &input[i * 16..i * 16 + 16],
            &mut out[i * 8..i * 8 + 16],
        );
        salsa_xor(
            tmp,
            &input[i * 16 + 16..i * 16 + 32],
            &mut out[i * 8 + r * 16..i * 8 + r * 16 + 16],
        );
    }
}

fn smix(b: &mut [u8], r: usize, n: usize, v: &mut [u32], xy: &mut [u32]) {
    let mut tmp = [0u32; 16];
    let r32 = 32 * r;
    let (x, y) = xy.split_at_mut(r32);
    for (i, w) in x.iter_mut().enumerate() {
        *w = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
    }
    let mut i = 0;
    while i < n {
        v[i * r32..(i + 1) * r32].copy_from_slice(x);
        block_mix(&mut tmp, x, y, r);
        v[(i + 1) * r32..(i + 2) * r32].copy_from_slice(y);
        block_mix(&mut tmp, y, x, r);
        i += 2;
    }
    let integer = |x: &[u32]| -> usize {
        let j = (2 * r - 1) * 16;
        (u64::from(x[j]) | (u64::from(x[j + 1]) << 32)) as usize
    };
    let mut i = 0;
    while i < n {
        let j = integer(x) & (n - 1);
        for (a, b) in x.iter_mut().zip(&v[j * r32..(j + 1) * r32]) {
            *a ^= b;
        }
        block_mix(&mut tmp, x, y, r);
        let j = integer(y) & (n - 1);
        for (a, b) in y.iter_mut().zip(&v[j * r32..(j + 1) * r32]) {
            *a ^= b;
        }
        block_mix(&mut tmp, y, x, r);
        i += 2;
    }
    for (i, w) in x.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
}

/// `pkcs8.ParsePKCS8PrivateKey(der, password)` (non-empty password) followed by
/// `x509.MarshalPKCS8PrivateKey`: the PKCS#8 DER Go puts in the re-encoded PEM block.
pub fn decrypt_pkcs8(der: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    // encryptedPrivateKeyInfo{EncryptionAlgorithm pkix.AlgorithmIdentifier, EncryptedData []byte}
    let outer = (|| -> goasn1::R<_> {
        let mut top = Fields::new(der);
        let mut f = top.seq()?;
        let alg = f.alg_id()?;
        let data = f.bytes()?;
        Ok((alg, data))
    })();
    let Ok(((alg_oid, alg_params), encrypted)) = outer else {
        return Err(go("pkcs8: only PKCS #5 v2.0 supported"));
    };
    if alg_oid != OID_PBES2 {
        return Err(go("pkcs8: only PBES2 supported"));
    }
    // pbes2Params{KeyDerivationFunc, EncryptionScheme pkix.AlgorithmIdentifier}
    let params = (|| -> goasn1::R<_> {
        let mut top = Fields::new(alg_params);
        let mut f = top.seq()?;
        let kdf = f.alg_id()?;
        let enc = f.alg_id()?;
        Ok((kdf, enc))
    })();
    let Ok(((kdf_oid, kdf_params), (enc_oid, enc_params))) = params else {
        return Err(go("pkcs8: invalid PBES2 parameters"));
    };
    // parseEncryptionScheme
    let Some(ciph) = pkcs8_cipher(&enc_oid) else {
        return Err(go(format!(
            "pkcs8: unsupported cipher (OID: {})",
            goasn1::oid_string(&enc_oid)
        )));
    };
    let Ok(iv) = Fields::new(enc_params).bytes() else {
        return Err(go("pkcs8: invalid cipher parameters"));
    };
    // parseKeyDerivationFunc
    let key_size = ciph.key_size();
    let symkey = if kdf_oid == OID_PBKDF2 {
        // pbkdf2Params{Salt []byte, IterationCount int, PRF pkix.AlgorithmIdentifier `optional`}
        let p = (|| -> goasn1::R<_> {
            let mut top = Fields::new(kdf_params);
            let mut f = top.seq()?;
            let salt = f.bytes()?;
            let iter = f.int()?;
            let prf = match f.opt_seq()? {
                Some(mut a) => {
                    let oid = a.oid()?;
                    a.raw(true)?;
                    Some(oid)
                }
                None => None,
            };
            Ok((salt, iter, prf))
        })();
        let Ok((salt, iter, prf)) = p else {
            return Err(go("pkcs8: invalid KDF parameters"));
        };
        match prf.as_deref() {
            None | Some([]) | Some(OID_HMAC_SHA1) => {
                pbkdf2(Prf::Sha1, password, salt, iter, key_size)
            }
            Some(OID_HMAC_SHA256) => pbkdf2(Prf::Sha256, password, salt, iter, key_size),
            Some(_) => return Err(go("pkcs8: unsupported hash function")),
        }
    } else if kdf_oid == OID_SCRYPT {
        // scryptParams{Salt []byte, CostParameter, BlockSize, ParallelizationParameter int}
        let p = (|| -> goasn1::R<_> {
            let mut top = Fields::new(kdf_params);
            let mut f = top.seq()?;
            Ok((f.bytes()?, f.int()?, f.int()?, f.int()?))
        })();
        let Ok((salt, n, r, p)) = p else {
            return Err(go("pkcs8: invalid KDF parameters"));
        };
        scrypt(password, salt, n, r, p, key_size)?
    } else {
        return Err(go(format!(
            "pkcs8: unsupported KDF (OID: {})",
            goasn1::oid_string(&kdf_oid)
        )));
    };
    // cipher.Decrypt: Go panics on a wrong IV size or partial blocks.
    let bs = ciph.block_size();
    if iv.len() != bs {
        // Go panics (ADR-024).
        return Err(Error::Unsupported(godiag::crash::panic(
            "cipher.NewCBCDecrypter: IV length must equal block size",
        )));
    }
    if encrypted.len() % bs != 0 {
        // Go panics (ADR-024).
        return Err(Error::Unsupported(godiag::crash::panic(
            "crypto/cipher: input not full blocks",
        )));
    }
    let plain = ciph.cbc_decrypt(&symkey, iv, encrypted)?;
    match parse_pkcs8_key(&plain)? {
        Some(der) => Ok(der),
        None => Err(go("pkcs8: incorrect password")),
    }
}

const OID_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
const OID_EC: &[u32] = &[1, 2, 840, 10045, 2, 1];
const OID_ED25519: &[u32] = &[1, 3, 101, 112];
const OID_X25519: &[u32] = &[1, 3, 101, 110];
const OID_P224: &[u32] = &[1, 3, 132, 0, 33];
const OID_P256: &[u32] = &[1, 2, 840, 10045, 3, 1, 7];
const OID_P384: &[u32] = &[1, 3, 132, 0, 34];
const OID_P521: &[u32] = &[1, 3, 132, 0, 35];

/// DER of an OID (for the ones this module writes).
fn oid_der(oid: &[u32]) -> Vec<u8> {
    let mut c = Vec::new();
    let first = oid[0] * 40 + oid[1];
    for &v in std::iter::once(&first).chain(&oid[2..]) {
        let mut tmp = vec![(v & 0x7f) as u8];
        let mut v = v >> 7;
        while v > 0 {
            tmp.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        c.extend(tmp);
    }
    write::tlv(0x06, &c)
}

/// Go's `x509.ParsePKCS8PrivateKey(plain)`: `Ok(Some(der))` with the key re-marshaled as
/// `x509.MarshalPKCS8PrivateKey` does, `Ok(None)` when Go fails.
fn parse_pkcs8_key(plain: &[u8]) -> Result<Option<Vec<u8>>> {
    // pkcs8{Version int, Algo pkix.AlgorithmIdentifier, PrivateKey []byte}; trailing bytes
    // (the CBC padding) ignored, as asn1.Unmarshal's rest is.
    let parsed = (|| -> goasn1::R<_> {
        let mut top = Fields::new(plain);
        let mut f = top.seq()?;
        let _version = f.int()?;
        let alg = f.alg_id()?;
        let key = f.bytes()?;
        Ok((alg, key))
    })();
    let Ok(((oid, params), key)) = parsed else {
        return Ok(None);
    };
    if oid == OID_RSA {
        return rsa_key(key);
    }
    if oid == OID_EC {
        let named = Fields::new(params).oid().ok();
        return ec_key(named, key);
    }
    if oid == OID_ED25519 {
        if !params.is_empty() {
            return Ok(None);
        }
        let Ok(seed) = Fields::new(key).bytes() else {
            return Ok(None);
        };
        if seed.len() != 32 {
            return Ok(None);
        }
        let alg = write::seq(&[&oid_der(OID_ED25519)]);
        return Ok(Some(write::seq(&[
            &write::uint(&[]),
            &alg,
            &write::tlv(0x04, &write::tlv(0x04, seed)),
        ])));
    }
    if oid == OID_X25519 {
        // ecdh.X25519().NewPrivateKey: exactly 32 bytes; re-marshaled as an OCTET STRING
        // (tls.X509KeyPair then judges the key type).
        if !params.is_empty() {
            return Ok(None);
        }
        let Ok(k) = Fields::new(key).bytes() else {
            return Ok(None);
        };
        if k.len() != 32 {
            return Ok(None);
        }
        let alg = write::seq(&[&oid_der(OID_X25519)]);
        return Ok(Some(write::seq(&[
            &write::uint(&[]),
            &alg,
            &write::tlv(0x04, &write::tlv(0x04, k)),
        ])));
    }
    if let [2, 16, 840, 1, 101, 3, 4, 3, 17..=19] = oid.as_slice() {
        // ML-DSA-44/65/87: only the seed-only form (`[0] IMPLICIT OCTET STRING` of 32
        // bytes) parses; MarshalPKCS8PrivateKey writes that same form back.
        if !params.is_empty() || key.len() != 34 || key[0] != 0x80 || key[1] != 32 {
            return Ok(None);
        }
        let alg = write::seq(&[&oid_der(&oid)]);
        return Ok(Some(write::seq(&[
            &write::uint(&[]),
            &alg,
            &write::tlv(0x04, key),
        ])));
    }
    Ok(None)
}

/// An EC curve's public key derivation from the private scalar (SEC 1 bytes).
type PublicFn = fn(&[u8]) -> Option<Vec<u8>>;

/// `parseECPrivateKey(namedCurveOID, der)` + `ecdsa.ParseRawPrivateKey`, re-marshaled.
fn ec_key(named: Option<Vec<u32>>, der: &[u8]) -> Result<Option<Vec<u8>>> {
    // ecPrivateKey{Version int, PrivateKey []byte, NamedCurveOID `optional,explicit,tag:0`,
    // PublicKey BitString `optional,explicit,tag:1`}
    let mut top = Fields::new(der);
    let Ok(mut f) = top.seq() else {
        return Ok(None);
    };
    let (Ok(version), Ok(k)) = (f.int(), f.bytes()) else {
        return Ok(None);
    };
    let inner_oid = match f.explicit(0, goasn1::TAG_OID, false) {
        Explicit::Absent => None,
        Explicit::Present(e) => match goasn1::parse_oid(e.content) {
            Ok(o) => Some(o),
            Err(_) => return Ok(None),
        },
        Explicit::Bad => return Ok(None),
    };
    match f.explicit(1, goasn1::TAG_BIT_STRING, false) {
        Explicit::Absent => {}
        Explicit::Present(e) => {
            if goasn1::check_bit_string(e.content).is_err() {
                return Ok(None);
            }
        }
        Explicit::Bad => return Ok(None),
    }
    if version != 1 {
        return Ok(None);
    }
    let curve = named.or(inner_oid).unwrap_or_default();
    let (size, public): (usize, PublicFn) = match curve.as_slice() {
        OID_P256 => (32, |k| {
            Some(
                p256::SecretKey::from_slice(k)
                    .ok()?
                    .public_key()
                    .to_sec1_bytes()
                    .to_vec(),
            )
        }),
        OID_P384 => (48, |k| {
            Some(
                p384::SecretKey::from_slice(k)
                    .ok()?
                    .public_key()
                    .to_sec1_bytes()
                    .to_vec(),
            )
        }),
        OID_P521 => (66, |k| {
            Some(
                p521::SecretKey::from_slice(k)
                    .ok()?
                    .public_key()
                    .to_sec1_bytes()
                    .to_vec(),
            )
        }),
        OID_P224 => (28, |k| {
            Some(
                p224::SecretKey::from_slice(k)
                    .ok()?
                    .public_key()
                    .to_sec1_bytes()
                    .to_vec(),
            )
        }),
        _ => return Ok(None),
    };
    // k < order (and, with it, the length rule), k != 0: exactly what from_slice checks on
    // the padded scalar.
    let start = k.iter().position(|&b| b != 0).unwrap_or(k.len());
    let mag = &k[start..];
    if mag.len() > size {
        return Ok(None);
    }
    let mut scalar = vec![0u8; size];
    scalar[size - mag.len()..].copy_from_slice(mag);
    let Some(pubkey) = public(&scalar) else {
        return Ok(None);
    };
    // marshalECPrivateKeyWithOID(key, nil) inside the PKCS#8 wrapping.
    let mut bits = vec![0u8];
    bits.extend_from_slice(&pubkey);
    let ec = write::seq(&[
        &write::tlv(0x02, &[1]),
        &write::tlv(0x04, &scalar),
        &write::tlv(0xa1, &write::tlv(0x03, &bits)),
    ]);
    let alg = write::seq(&[&oid_der(OID_EC), &oid_der(&curve)]);
    Ok(Some(write::seq(&[
        &write::uint(&[]),
        &alg,
        &write::tlv(0x04, &ec),
    ])))
}

/// `x509.ParsePKCS1PrivateKey` (with Go 1.27's `rsa.PrivateKey.Validate`), re-marshaled.
fn rsa_key(der: &[u8]) -> Result<Option<Vec<u8>>> {
    use goasn1::BigInt;
    let mut top = Fields::new(der);
    let parsed = (|| -> goasn1::R<_> {
        let mut f = top.seq()?;
        let version = f.int()?;
        let n = f.big(false)?.ok_or(goasn1::Bad)?;
        let e = f.int()?;
        let d = f.big(false)?.ok_or(goasn1::Bad)?;
        let p = f.big(false)?.ok_or(goasn1::Bad)?;
        let q = f.big(false)?.ok_or(goasn1::Bad)?;
        let dp = f.big(true)?;
        let dq = f.big(true)?;
        let qinv = f.big(true)?;
        let more = f.typed(goasn1::TAG_SEQUENCE, true, true)?;
        Ok((version, n, e, d, p, q, dp, dq, qinv, more))
    })();
    let Ok((version, n, e, d, p, q, dp, dq, qinv, more)) = parsed else {
        return Ok(None);
    };
    if !top.rest().is_empty() {
        return Ok(None);
    }
    if version > 1 {
        return Ok(None);
    }
    let nonpos = |b: &Option<BigInt>| b.as_ref().is_some_and(|b| !b.positive());
    if !n.positive()
        || !d.positive()
        || !p.positive()
        || !q.positive()
        || nonpos(&dp)
        || nonpos(&dq)
        || nonpos(&qinv)
    {
        return Ok(None);
    }
    // AdditionalPrimes: SEQUENCE OF {Prime, Exp, Coeff} (Exp and Coeff are recomputed).
    let mut extra: Vec<Vec<u8>> = Vec::new();
    if let Some(m) = more {
        let mut f = Fields::new(m.content);
        while !f.rest().is_empty() {
            let prime = (|| -> goasn1::R<_> {
                let mut s = f.seq()?;
                let prime = s.big(false)?.ok_or(goasn1::Bad)?;
                s.big(false)?.ok_or(goasn1::Bad)?;
                s.big(false)?.ok_or(goasn1::Bad)?;
                Ok(prime)
            })();
            let Ok(prime) = prime else {
                return Ok(None);
            };
            // x509: private key contains zero or negative prime
            if !prime.positive() {
                return Ok(None);
            }
            extra.push(prime.magnitude);
        }
    }
    use num_bigint_dig::{BigUint, ModInverse};
    let modinv = |a: &BigUint, m: &BigUint| -> Option<BigUint> {
        a.mod_inverse(m).and_then(|x| x.to_biguint())
    };
    let big = |b: &[u8]| BigUint::from_bytes_be(b);
    let one = BigUint::from(1u8);
    let (bn, bd, bp, bq) = (
        big(&n.magnitude),
        big(&d.magnitude),
        big(&p.magnitude),
        big(&q.magnitude),
    );
    if !extra.is_empty() {
        // precomputeLegacy: NewPrivateKeyWithoutCRT (checkPublicKey, d < N; no further
        // checks for multi-prime keys), every prime > 1, the CRT inverses must exist.
        if !rsa_public_ok(&n.magnitude, e) || bd >= bn {
            return Ok(None);
        }
        let primes: Vec<BigUint> = extra.iter().map(|x| big(x)).collect();
        if bp <= one || bq <= one || primes.iter().any(|x| *x <= one) {
            return Ok(None);
        }
        let Some(qinv) = modinv(&bq, &bp) else {
            return Ok(None);
        };
        let mut r = &bp * &bq;
        let mut extra_der = Vec::new();
        for prime in primes {
            // crypto/rsa: prime factors are not relatively prime
            let Some(coeff) = modinv(&(&r % &prime), &prime) else {
                return Ok(None);
            };
            let exp = &bd % (&prime - &one);
            extra_der.push(write::seq(&[
                &write::uint(&prime.to_bytes_be()),
                &write::uint(&strip0(exp.to_bytes_be())),
                &write::uint(&strip0(coeff.to_bytes_be())),
            ]));
            r *= &prime;
        }
        let dp = &bd % (&bp - &one);
        let dq = &bd % (&bq - &one);
        let parts: Vec<&[u8]> = extra_der.iter().map(Vec::as_slice).collect();
        let e_bytes = (e as u64).to_be_bytes();
        let ints = [
            write::uint(&[1]),
            write::uint(&n.magnitude),
            write::uint(&e_bytes),
            write::uint(&d.magnitude),
            write::uint(&p.magnitude),
            write::uint(&q.magnitude),
            write::uint(&strip0(dp.to_bytes_be())),
            write::uint(&strip0(dq.to_bytes_be())),
            write::uint(&strip0(qinv.to_bytes_be())),
            write::seq(&parts),
        ];
        let refs: Vec<&[u8]> = ints.iter().map(Vec::as_slice).collect();
        return Ok(Some(pkcs8_rsa(&write::seq(&refs))));
    }
    // Without all three CRT values Go recomputes them (rsa.NewPrivateKey): moduli N, P, Q,
    // P-1 and Q-1 above one, d < N, an odd p, qInv = q^(p-2) mod p; then the same checks.
    let (dp, dq, qinv) = match (dp, dq, qinv) {
        (Some(dp), Some(dq), Some(qinv)) => (dp.magnitude, dq.magnitude, qinv.magnitude),
        _ => {
            let two = BigUint::from(2u8);
            if bn <= one || bp <= two || bq <= two || bd >= bn {
                return Ok(None);
            }
            if p.magnitude.last().is_none_or(|b| b & 1 == 0) {
                return Ok(None);
            }
            let dp = &bd % (&bp - &one);
            let dq = &bd % (&bq - &one);
            let qinv = (&bq % &bp).modpow(&(&bp - &two), &bp);
            (
                strip0(dp.to_bytes_be()),
                strip0(dq.to_bytes_be()),
                strip0(qinv.to_bytes_be()),
            )
        }
    };
    if !rsa_check(
        &n.magnitude,
        e,
        &d.magnitude,
        &p.magnitude,
        &q.magnitude,
        &dp,
        &dq,
        &qinv,
    ) {
        // `GODEBUG=x509rsacrt=0` is ignored (D6): the CRT values are checked as by default.
        return Ok(None);
    }
    let e_bytes = (e as u64).to_be_bytes();
    let pkcs1 = write::seq(&[
        &write::uint(&[]),
        &write::uint(&n.magnitude),
        &write::uint(&e_bytes),
        &write::uint(&d.magnitude),
        &write::uint(&p.magnitude),
        &write::uint(&q.magnitude),
        &write::uint(&dp),
        &write::uint(&dq),
        &write::uint(&qinv),
    ]);
    Ok(Some(pkcs8_rsa(&pkcs1)))
}

/// `x509.MarshalPKCS8PrivateKey` of an RSA key: the PKCS#1 key in the PKCS#8 wrapping.
fn pkcs8_rsa(pkcs1: &[u8]) -> Vec<u8> {
    let alg = write::seq(&[&oid_der(OID_RSA), &[0x05, 0x00]]);
    write::seq(&[&write::uint(&[]), &alg, &write::tlv(0x04, pkcs1)])
}

/// A big-endian magnitude without leading zero bytes (zero is empty).
fn strip0(mut b: Vec<u8>) -> Vec<u8> {
    let s = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b.drain(..s);
    b
}

/// `checkPublicKey`: an odd modulus, an odd exponent from 3 to 2^31 - 1.
fn rsa_public_ok(n: &[u8], e: i64) -> bool {
    n.last().is_some_and(|b| b & 1 == 1) && e >= 2 && e & 1 == 1 && e <= i64::from(i32::MAX)
}

/// Go 1.27.3's checks for a two-prime key with its CRT values (`checkPublicKey`,
/// `NewPrivateKeyWithPrecomputation`, `checkPrivateKey`): whether Go accepts it. Moduli
/// must exceed one (`bigmod.NewModulus`), so P or Q of 2 or less fails; `e * dX mod (X-1)`
/// is computed exactly.
#[allow(clippy::too_many_arguments)]
fn rsa_check_inner(
    n: &[u8],
    e: i64,
    d: &[u8],
    p: &[u8],
    q: &[u8],
    dp: &[u8],
    dq: &[u8],
    qinv: &[u8],
) -> Option<bool> {
    use crypto_bigint::{BoxedUint, NonZero};
    use std::cmp::Ordering;
    // Numbers as big-endian magnitudes without leading zeros.
    fn strip(b: &[u8]) -> Vec<u8> {
        let s = b.iter().position(|&x| x != 0).unwrap_or(b.len());
        b[s..].to_vec()
    }
    fn cmp(a: &[u8], b: &[u8]) -> Ordering {
        let (a, b) = (strip(a), strip(b));
        a.len().cmp(&b.len()).then_with(|| a.cmp(&b))
    }
    fn bits(b: &[u8]) -> u32 {
        let b = strip(b);
        b.first()
            .map_or(0, |&x| 8 * (b.len() as u32 - 1) + (8 - x.leading_zeros()))
    }
    let big = |b: &[u8]| BoxedUint::from_be_slice_vartime(&strip(b));
    let bytes_of = |x: &BoxedUint| strip(&x.to_be_bytes());
    // (a * b) mod m and a mod m, as bytes.
    let mulmod = |a: &[u8], b: &[u8], m: &[u8]| -> Option<Vec<u8>> {
        let m = NonZero::new(big(m)).into_option()?;
        Some(bytes_of(&{
            #[allow(deprecated)]
            let prod = big(a).mul(big(b));
            prod.rem(&m)
        }))
    };
    let modulo = |a: &[u8], m: &[u8]| -> Option<Vec<u8>> {
        let m = NonZero::new(big(m)).into_option()?;
        Some(bytes_of(&big(a).rem(&m)))
    };
    // a - b for a >= b.
    let sub = |a: &[u8], b: &[u8]| -> Option<Vec<u8>> {
        let (a, b) = (strip(a), strip(b));
        let mut out = a.clone();
        let mut borrow = 0i16;
        for i in 0..out.len() {
            let ai = out.len() - 1 - i;
            let bv = if i < b.len() {
                i16::from(b[b.len() - 1 - i])
            } else {
                0
            };
            let mut v = i16::from(a[ai]) - bv - borrow;
            borrow = 0;
            if v < 0 {
                v += 256;
                borrow = 1;
            }
            out[ai] = v as u8;
        }
        (borrow == 0 && b.len() <= a.len()).then(|| strip(&out))
    };
    // checkPublicKey
    if n.last().is_none_or(|b| b & 1 == 0) {
        return Some(false);
    }
    if e < 2 || e & 1 == 0 || e > i64::from(i32::MAX) {
        return Some(false);
    }
    let e = strip(&(e as u64).to_be_bytes());
    // NewModulus of N, P, Q and of P-1, Q-1: values this small are not judged.
    if cmp(p, &[2]) != Ordering::Greater || cmp(q, &[2]) != Ordering::Greater {
        return Some(false);
    }
    // SetBytes(d, N), SetBytes(qInv, P): d < N, qInv < P.
    if cmp(d, n) != Ordering::Less || cmp(qinv, p) != Ordering::Less {
        return Some(false);
    }
    // p < N, q < N, p*q ≡ 0 mod N.
    if cmp(p, n) != Ordering::Less || cmp(q, n) != Ordering::Less {
        return Some(false);
    }
    if !mulmod(p, q, n)?.is_empty() {
        return Some(false);
    }
    let pm1 = sub(p, &[1])?;
    let qm1 = sub(q, &[1])?;
    for (m1, dx) in [(&pm1, dp), (&qm1, dq)] {
        if cmp(dx, m1) != Ordering::Less {
            return Some(false);
        }
        if mulmod(&e, dx, m1)? != [1] {
            return Some(false);
        }
    }
    if mulmod(&modulo(q, p)?, qinv, p)? != [1] {
        return Some(false);
    }
    if cmp(&modulo(d, &pm1)?, dp) != Ordering::Equal
        || cmp(&modulo(d, &qm1)?, dq) != Ordering::Equal
    {
        return Some(false);
    }
    let diff = match cmp(p, q) {
        Ordering::Equal => return Some(false),
        Ordering::Greater => sub(p, q)?,
        Ordering::Less => sub(q, p)?,
    };
    if i64::from(bits(&diff)) <= i64::from(bits(n) / 2) - 100 {
        return Some(false);
    }
    // d > 2^(nlen/2)
    if bits(d) <= bits(n) / 2 {
        return Some(false);
    }
    Some(true)
}

/// [`rsa_check_inner`]; an arithmetic step that cannot run (a zero modulus) is Go's error.
#[allow(clippy::too_many_arguments)]
fn rsa_check(
    n: &[u8],
    e: i64,
    d: &[u8],
    p: &[u8],
    q: &[u8],
    dp: &[u8],
    dq: &[u8],
    qinv: &[u8],
) -> bool {
    rsa_check_inner(n, e, d, p, q, dp, dq, qinv).unwrap_or(false)
}

/// `pem.Encode` of a block without headers.
pub fn pem_encode(type_: &str, bytes: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = format!("-----BEGIN {type_}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {type_}-----\n"));
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// X25519, seed-only ML-DSA and P-224 keys parse and are re-marshaled as Go's
    /// `x509.MarshalPKCS8PrivateKey` writes them; other ML-DSA forms fail as in Go.
    #[test]
    fn x25519_mldsa_p224_like_go() {
        let pkcs8 = |oid: &[u32], params: &[u8], key: &[u8]| {
            let mut alg = oid_der(oid);
            alg.extend_from_slice(params);
            write::seq(&[
                &write::uint(&[]),
                &write::tlv(0x30, &alg),
                &write::tlv(0x04, key),
            ])
        };
        let x = pkcs8(OID_X25519, &[], &write::tlv(0x04, &[7u8; 32]));
        assert_eq!(parse_pkcs8_key(&x).unwrap(), Some(x.clone()));
        assert_eq!(
            parse_pkcs8_key(&pkcs8(OID_X25519, &[], &write::tlv(0x04, &[7u8; 31]))).unwrap(),
            None
        );
        let mldsa: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
        let mut seed = vec![0x80, 32];
        seed.extend([9u8; 32]);
        let m = pkcs8(mldsa, &[], &seed);
        assert_eq!(parse_pkcs8_key(&m).unwrap(), Some(m.clone()));
        // Expanded keys and both forms are not supported by Go either.
        assert_eq!(
            parse_pkcs8_key(&pkcs8(mldsa, &[], &write::tlv(0x04, &[1; 32]))).unwrap(),
            None
        );
        // P-224: the public key is derived and written as Go does.
        let mut k = vec![0u8; 27];
        k.push(5);
        let ec = write::seq(&[&write::tlv(0x02, &[1]), &write::tlv(0x04, &k)]);
        let p = pkcs8(OID_EC, &oid_der(OID_P224), &ec);
        let out = parse_pkcs8_key(&p).unwrap().expect("a P-224 key");
        assert!(out.len() > p.len(), "public key added");
    }

    #[test]
    fn hex_texts() {
        let e = |s: &str| match hex_decode(s) {
            Err(Error::Go(m)) => m,
            other => panic!("{other:?}"),
        };
        assert_eq!(e("0g"), "encoding/hex: invalid byte: U+0067 'g'");
        assert_eq!(e("abc"), "encoding/hex: odd length hex string");
        assert_eq!(e("ab\x01"), "encoding/hex: invalid byte: U+0001");
        assert_eq!(e(" 0"), "encoding/hex: invalid byte: U+0020 ' '");
    }

    #[test]
    fn scrypt_rfc7914_vector() {
        let k = scrypt(b"password", b"NaCl", 1024, 8, 16, 64).unwrap();
        assert_eq!(k[..8], [0xfd, 0xba, 0xbe, 0x1c, 0x9d, 0x34, 0x72, 0x00]);
    }

    #[test]
    fn pbkdf2_rfc6070_vector() {
        let k = pbkdf2(Prf::Sha1, b"password", b"salt", 2, 20);
        assert_eq!(k[..4], [0xea, 0x6c, 0x01, 0x4d]);
        // Go: an iteration count below 1 runs one iteration.
        assert_eq!(
            pbkdf2(Prf::Sha1, b"password", b"salt", 0, 20),
            pbkdf2(Prf::Sha1, b"password", b"salt", 1, 20)
        );
    }
}
