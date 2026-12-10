//! SCRAM-SHA-1 / SCRAM-SHA-256 client (RFC 5802 / RFC 7677) as mongo-go-driver v1.17 uses it
//! (`x/mongo/driver/auth/scram.go` with `github.com/xdg-go/scram`): no channel binding
//! (`n,,`), username escaping (`=` -> `=3D`, `,` -> `=2C`), at least 4096 iterations, SHA-1
//! with MongoDB's password digest (`hex(md5(user + ":mongo:" + password))`), SHA-256 with a
//! SASLprep'ed password (only ASCII without control characters is accepted here, for which
//! SASLprep is the identity).

use base64::Engine as _;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use schema_rs::{Error, Result};

/// The two SCRAM mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    Sha1,
    Sha256,
}

impl Mechanism {
    /// The mechanism name the driver sends and prints.
    pub fn name(self) -> &'static str {
        match self {
            Mechanism::Sha1 => "SCRAM-SHA-1",
            Mechanism::Sha256 => "SCRAM-SHA-256",
        }
    }
}

const MIN_ITERATIONS: u32 = 4096;

/// Characters SASLprep (RFC 4013, xdg-go/stringprep: B.1 and C.1.2 mappings, NFKC, the C.*
/// and A.1 prohibitions, bidi rules) leaves as they are: printable ASCII, and the letters of
/// Latin-1 Supplement and Latin Extended-A that are assigned in Unicode 3.2 and have no
/// compatibility decomposition (their NFKC form is themselves). A password made of these is
/// its own SASLprep output; any other password is declined.
pub fn saslprep_identity(c: char) -> bool {
    match c as u32 {
        0x20..=0x7e => true,
        0xc0..=0xff => c != '\u{d7}' && c != '\u{f7}',
        0x100..=0x17e => !matches!(c as u32, 0x132 | 0x133 | 0x13f | 0x140 | 0x149),
        _ => false,
    }
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn unsupported(msg: &str) -> Error {
    Error::Unsupported(format!("SCRAM: {msg}"))
}

/// One SCRAM conversation.
pub struct Client {
    mech: Mechanism,
    password: Vec<u8>,
    nonce: String,
    client_first_bare: String,
    server_signature: Option<Vec<u8>>,
    completed: bool,
}

impl Client {
    /// Prepare a conversation; `nonce` is the client nonce (base64 of 24 random bytes in xdg).
    pub fn new(mech: Mechanism, username: &str, password: &str, nonce: String) -> Result<Self> {
        let password = match mech {
            Mechanism::Sha1 => {
                // mongoPasswordDigest: hex(md5(username + ":mongo:" + password)).
                let mut h = Md5::new();
                h.update(username.as_bytes());
                h.update(b":mongo:");
                h.update(password.as_bytes());
                h.finalize()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    .into_bytes()
            }
            Mechanism::Sha256 => {
                if !password.chars().all(saslprep_identity) {
                    return Err(unsupported(
                        "SASLprep of a password with characters outside printable ASCII and Latin-1/Latin Extended-A letters",
                    ));
                }
                password.as_bytes().to_vec()
            }
        };
        let user = username.replace('=', "=3D").replace(',', "=2C");
        let client_first_bare = format!("n={user},r={nonce}");
        Ok(Self {
            mech,
            password,
            nonce,
            client_first_bare,
            server_signature: None,
            completed: false,
        })
    }

    /// The client-first message (the `saslStart` payload).
    pub fn first(&self) -> Vec<u8> {
        format!("n,,{}", self.client_first_bare).into_bytes()
    }

    /// True once the server's signature was verified.
    pub fn completed(&self) -> bool {
        self.completed
    }

    /// Answer the next server message (xdg `Conversation.Step`).
    pub fn step(&mut self, server: &[u8]) -> Result<Vec<u8>> {
        if self.server_signature.is_none() {
            return self.final_message(server);
        }
        self.verify(server)?;
        Ok(Vec::new())
    }

    fn final_message(&mut self, server_first: &[u8]) -> Result<Vec<u8>> {
        let sf = std::str::from_utf8(server_first)
            .map_err(|_| unsupported("server-first message is not UTF-8"))?;
        let mut nonce = None;
        let mut salt = None;
        let mut iters = None;
        for (i, attr) in sf.split(',').enumerate() {
            let (k, v) = attr
                .split_once('=')
                .ok_or_else(|| unsupported("malformed server-first message"))?;
            match (i, k) {
                (0, "r") => nonce = Some(v),
                (1, "s") => salt = Some(v),
                (2, "i") => iters = Some(v),
                (0..=2, _) => return Err(unsupported("unexpected server-first attribute")),
                _ => {}
            }
        }
        let (Some(nonce), Some(salt), Some(iters)) = (nonce, salt, iters) else {
            return Err(unsupported("incomplete server-first message"));
        };
        if !nonce.starts_with(&self.nonce) {
            return Err(unsupported("server nonce does not extend the client nonce"));
        }
        let salt = b64()
            .decode(salt)
            .map_err(|_| unsupported("bad salt encoding"))?;
        let iters: u32 = iters
            .parse()
            .map_err(|_| unsupported("bad iteration count"))?;
        if iters < MIN_ITERATIONS {
            return Err(unsupported("iteration count below the driver's minimum"));
        }
        let without_proof = format!("c=biws,r={nonce}");
        let auth_message = format!("{},{sf},{without_proof}", self.client_first_bare);
        let (proof, server_sig) = match self.mech {
            Mechanism::Sha1 => {
                keys::<Hmac<sha1::Sha1>, sha1::Sha1>(&self.password, &salt, iters, &auth_message)?
            }
            Mechanism::Sha256 => keys::<Hmac<sha2::Sha256>, sha2::Sha256>(
                &self.password,
                &salt,
                iters,
                &auth_message,
            )?,
        };
        self.server_signature = Some(server_sig);
        Ok(format!("{without_proof},p={}", b64().encode(proof)).into_bytes())
    }

    fn verify(&mut self, server_final: &[u8]) -> Result<()> {
        let sf = std::str::from_utf8(server_final)
            .map_err(|_| unsupported("server-final message is not UTF-8"))?;
        let v = sf
            .strip_prefix("v=")
            .ok_or_else(|| unsupported("server-final message without a verifier"))?;
        let v = v.split(',').next().unwrap_or_default();
        let got = b64()
            .decode(v)
            .map_err(|_| unsupported("bad server signature encoding"))?;
        if Some(got) != self.server_signature {
            return Err(unsupported("server signature mismatch"));
        }
        self.completed = true;
        Ok(())
    }
}

fn hmac_of<M: Mac + hmac::digest::KeyInit>(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut m =
        <M as hmac::digest::KeyInit>::new_from_slice(key).map_err(|_| unsupported("HMAC key"))?;
    m.update(data);
    Ok(m.finalize().into_bytes().to_vec())
}

/// PBKDF2 (RFC 8018) with one output block, as SCRAM's `Hi()`.
fn hi<M: Mac + hmac::digest::KeyInit>(password: &[u8], salt: &[u8], iters: u32) -> Result<Vec<u8>> {
    let mut first = salt.to_vec();
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_of::<M>(password, &first)?;
    let mut out = u.clone();
    for _ in 1..iters {
        u = hmac_of::<M>(password, &u)?;
        for (o, x) in out.iter_mut().zip(&u) {
            *o ^= x;
        }
    }
    Ok(out)
}

/// (ClientProof, ServerSignature).
fn keys<M: Mac + hmac::digest::KeyInit, H: Digest>(
    password: &[u8],
    salt: &[u8],
    iters: u32,
    auth_message: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let salted = hi::<M>(password, salt, iters)?;
    let client_key = hmac_of::<M>(&salted, b"Client Key")?;
    let stored_key = H::digest(&client_key).to_vec();
    let client_sig = hmac_of::<M>(&stored_key, auth_message.as_bytes())?;
    let proof: Vec<u8> = client_key
        .iter()
        .zip(&client_sig)
        .map(|(a, b)| a ^ b)
        .collect();
    let server_key = hmac_of::<M>(&salted, b"Server Key")?;
    let server_sig = hmac_of::<M>(&server_key, auth_message.as_bytes())?;
    Ok((proof, server_sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7677 section 3 test vector (SCRAM-SHA-256, user "user", password "pencil").
    #[test]
    fn rfc7677_vector() {
        let mut c = Client::new(
            Mechanism::Sha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO".to_string(),
        )
        .unwrap();
        assert_eq!(c.first(), b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        let fin = c
            .step(b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
            .unwrap();
        assert_eq!(
            String::from_utf8(fin).unwrap(),
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert!(!c.completed());
        c.step(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
        assert!(c.completed());
    }

    /// RFC 5802 section 5 vector, with the password replaced by MongoDB's digest: the digest of
    /// ("user", "pencil") is what goes through PBKDF2, so check the digest and the framing.
    #[test]
    fn sha1_digest_and_escaping() {
        let c = Client::new(Mechanism::Sha1, "a=b,c", "pencil", "N".to_string()).unwrap();
        assert_eq!(c.first(), b"n,,n=a=3Db=2Cc,r=N");
        // md5("a=b,c:mongo:pencil")
        let mut h = Md5::new();
        h.update(b"a=b,c:mongo:pencil");
        let want: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(c.password, want.into_bytes());
    }

    #[test]
    fn low_iteration_count_is_unsupported() {
        let mut c = Client::new(Mechanism::Sha256, "u", "p", "abc".to_string()).unwrap();
        assert!(matches!(
            c.step(b"r=abcdef,s=QUJD,i=100"),
            Err(Error::Unsupported(_))
        ));
    }
}
