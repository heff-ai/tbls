//! SCRAM-SHA-1 / SCRAM-SHA-256 client (RFC 5802 / RFC 7677) as mongo-go-driver v1.17 uses it
//! (`x/mongo/driver/auth/scram.go` with `github.com/xdg-go/scram`): no channel binding
//! (`n,,`), username escaping (`=` -> `=3D`, `,` -> `=2C`), at least 4096 iterations, SHA-1
//! with MongoDB's password digest (`hex(md5(user + ":mongo:" + password))`), SHA-256 with a
//! SASLprep'ed password (`crate::saslprep`).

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
/// its own SASLprep output (the fast path of `crate::saslprep::prepare`).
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

/// A SCRAM error: xdg-go/scram's text (the conversation's `Step` error, wrapped by the
/// caller as mongo-go-driver does).
fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// Go text of bytes (ADR-018: escapes for bytes that are not UTF-8).
fn text(b: &[u8]) -> String {
    schema_rs::gostr::from_go_bytes(b).into_owned()
}

/// xdg-go/scram `parseField(s, k)`.
fn parse_field<'a>(s: &'a [u8], k: &str) -> Result<&'a [u8]> {
    let mut prefix = k.as_bytes().to_vec();
    prefix.push(b'=');
    s.strip_prefix(prefix.as_slice())
        .ok_or_else(|| go(format!("error parsing '{}' for field '{k}'", text(s))))
}

/// xdg-go/scram `parseFieldBase64`: Go's `base64.StdEncoding.DecodeString` error as is.
fn parse_field_base64(s: &[u8], k: &str) -> Result<Vec<u8>> {
    crate::gob64::std_decode(parse_field(s, k)?).map_err(go)
}

/// The conversation's state (xdg-go/scram `clientState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    First,
    Final,
    Done,
}

/// One SCRAM conversation (xdg-go/scram v1.1.2 `ClientConversation`, minimum 4096
/// iterations as mongo-go-driver sets it).
pub struct Client {
    mech: Mechanism,
    password: Vec<u8>,
    nonce: Vec<u8>,
    client_first_bare: Vec<u8>,
    server_signature: Vec<u8>,
    state: State,
    valid: bool,
}

impl Client {
    /// Prepare a conversation; `nonce` is the client nonce (base64 of 24 random bytes in xdg).
    /// `username` and `password` are Go strings (escapes stand for their bytes, ADR-018).
    pub fn new(mech: Mechanism, username: &str, password: &str, nonce: String) -> Result<Self> {
        let user = schema_rs::gostr::unescape(username);
        let pass = schema_rs::gostr::unescape(password);
        let password = match mech {
            Mechanism::Sha1 => {
                // mongoPasswordDigest: hex(md5(username + ":mongo:" + password)).
                crate::fips::md5()?;
                let mut h = Md5::new();
                h.update(&user);
                h.update(b":mongo:");
                h.update(&pass);
                h.finalize()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    .into_bytes()
            }
            // stringprep.SASLprep.Prepare (NewClient already checked that it succeeds).
            Mechanism::Sha256 => match crate::saslprep::prepare(password) {
                Ok(p) => schema_rs::gostr::unescape(&p).into_owned(),
                Err(crate::saslprep::Failure::Go(e)) => {
                    return Err(go(format!("error SASLprepping password: {e}")));
                }
            },
        };
        // encodeName: "=" -> "=3D", "," -> "=2C".
        let mut first = b"n=".to_vec();
        for &b in user.iter() {
            match b {
                b'=' => first.extend_from_slice(b"=3D"),
                b',' => first.extend_from_slice(b"=2C"),
                b => first.push(b),
            }
        }
        first.extend_from_slice(b",r=");
        first.extend_from_slice(nonce.as_bytes());
        Ok(Self {
            mech,
            password,
            nonce: nonce.into_bytes(),
            client_first_bare: first,
            server_signature: Vec::new(),
            state: State::First,
            valid: false,
        })
    }

    /// The client-first message (the `saslStart` payload).
    pub fn first(&self) -> Vec<u8> {
        let mut m = b"n,,".to_vec();
        m.extend_from_slice(&self.client_first_bare);
        m
    }

    /// `Conversation.Done()` (what mongo's `Completed` reports): the server-final message
    /// was handled, successfully or not.
    pub fn completed(&self) -> bool {
        self.state == State::Done
    }

    /// `Conversation.Valid()`: the server proved it knows the credentials.
    pub fn valid(&self) -> bool {
        self.valid
    }

    /// Answer the next server message (xdg `Conversation.Step`).
    pub fn step(&mut self, server: &[u8]) -> Result<Vec<u8>> {
        match self.state {
            State::First => {
                self.state = State::Final;
                self.final_message(server)
            }
            State::Final => {
                self.state = State::Done;
                self.verify(server)?;
                Ok(Vec::new())
            }
            State::Done => Err(go("Conversation already completed")),
        }
    }

    fn final_message(&mut self, s1: &[u8]) -> Result<Vec<u8>> {
        // parseServerFirst.
        if s1.starts_with(b"m=") {
            return Err(go("SCRAM message extensions are not supported"));
        }
        let fields: Vec<&[u8]> = s1.split(|b| *b == b',').collect();
        let [f0, f1, f2, ..] = fields.as_slice() else {
            return Err(go("not enough fields in first server message"));
        };
        let nonce = parse_field(f0, "r")?;
        let salt = parse_field_base64(f1, "s")?;
        let raw = parse_field(f2, "i")?;
        let iters = crate::gostr::atoi(&text(raw))
            .map_err(|e| go(format!("error parsing field 'i': {e}")))?;
        if !nonce.starts_with(&self.nonce) {
            return Err(go("server nonce did not extend client nonce"));
        }
        if iters < i64::from(MIN_ITERATIONS) {
            return Err(go(format!("server requested too few iterations ({iters})")));
        }
        let iters = u32::try_from(iters).unwrap_or(u32::MAX);
        let mut without_proof = b"c=biws,r=".to_vec();
        without_proof.extend_from_slice(nonce);
        let mut auth_message = self.client_first_bare.clone();
        auth_message.push(b',');
        auth_message.extend_from_slice(s1);
        auth_message.push(b',');
        auth_message.extend_from_slice(&without_proof);
        // xdg-go/pbkdf2 starts with crypto/hmac.New(h, password): FIPS 140-only checks.
        crate::fips::hmac(self.password.len(), self.mech == Mechanism::Sha256)?;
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
        self.server_signature = server_sig;
        let mut out = without_proof;
        out.extend_from_slice(b",p=");
        out.extend_from_slice(b64().encode(proof).as_bytes());
        Ok(out)
    }

    fn verify(&mut self, s2: &[u8]) -> Result<()> {
        // parseServerFinal: the verifier, else an "e=" server error.
        let f0 = s2.split(|b| *b == b',').next().unwrap_or_default();
        match parse_field_base64(f0, "v") {
            Ok(v) => {
                if v != self.server_signature {
                    return Err(go("server validation failed"));
                }
            }
            Err(_) => {
                let e = parse_field(f0, "e")?;
                if !e.is_empty() {
                    return Err(go(format!("server error: {}", text(e))));
                }
                // An empty "e=": no error and no verifier, so the comparison fails.
                if !self.server_signature.is_empty() {
                    return Err(go("server validation failed"));
                }
            }
        }
        self.valid = true;
        Ok(())
    }
}

fn hmac_of<M: Mac + hmac::digest::KeyInit>(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    // HMAC takes keys of any length (`new_from_slice` cannot fail for it).
    let mut m = <M as hmac::digest::KeyInit>::new_from_slice(key)
        .map_err(|_| go("internal error: HMAC key"))?;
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
    auth_message: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let salted = hi::<M>(password, salt, iters)?;
    let client_key = hmac_of::<M>(&salted, b"Client Key")?;
    let stored_key = H::digest(&client_key).to_vec();
    let client_sig = hmac_of::<M>(&stored_key, auth_message)?;
    let proof: Vec<u8> = client_key
        .iter()
        .zip(&client_sig)
        .map(|(a, b)| a ^ b)
        .collect();
    let server_key = hmac_of::<M>(&salted, b"Server Key")?;
    let server_sig = hmac_of::<M>(&server_key, auth_message)?;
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
        assert!(c.completed() && c.valid());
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
    fn xdg_error_texts() {
        let step = |m: &[u8]| {
            let mut c = Client::new(Mechanism::Sha256, "u", "p", "abc".to_string()).unwrap();
            match c.step(m) {
                Err(Error::Go(t)) => t,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(
            step(b"r=abcdef,s=QUJD,i=100"),
            "server requested too few iterations (100)"
        );
        assert_eq!(
            step(b"r=xyz,s=QUJD,i=4096"),
            "server nonce did not extend client nonce"
        );
        assert_eq!(
            step(b"r=abc,s=QUJD"),
            "not enough fields in first server message"
        );
        assert_eq!(
            step(b"m=x,r=abc,s=QUJD"),
            "SCRAM message extensions are not supported"
        );
        assert_eq!(
            step(b"x=abc,s=QUJD,i=1"),
            "error parsing 'x=abc' for field 'r'"
        );
        assert_eq!(
            step(b"r=abc,s=QU!D,i=1"),
            "illegal base64 data at input byte 2"
        );
        assert_eq!(
            step(b"r=abcd,s=QUJD,i=x"),
            "error parsing field 'i': strconv.Atoi: parsing \"x\": invalid syntax"
        );
        let mut c = Client::new(Mechanism::Sha256, "u", "p", "abc".to_string()).unwrap();
        c.step(b"r=abcd,s=QUJD,i=4096").unwrap();
        match c.step(b"e=other-error") {
            Err(Error::Go(t)) => assert_eq!(t, "server error: other-error"),
            other => panic!("{other:?}"),
        }
        assert!(c.completed() && !c.valid());
        match c.step(b"") {
            Err(Error::Go(t)) => assert_eq!(t, "Conversation already completed"),
            other => panic!("{other:?}"),
        }
    }
}
