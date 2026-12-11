//! lib/pq v1.12.3 `scram` (`scram.Client` with SHA-256): the client side of
//! SCRAM-SHA-256 exactly as lib/pq runs it. lib/pq does not SASLprep the password (it is
//! used as given) and puts the escaped user name in the client-first message; the error
//! texts are lib/pq's.

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Go `base64.StdEncoding` (padding required, non-zero trailing bits accepted).
fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    )
}

/// `%q` of bytes (Go quotes `[]byte` like a string).
fn q(b: &[u8]) -> String {
    datasource_rs::goquote::go_quote_bytes(b).unwrap_or_else(|_| format!("{b:?}"))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(key).unwrap_or_else(|_| {
        // HMAC accepts keys of any length.
        <HmacSha256 as KeyInit>::new_from_slice(&[]).expect("empty HMAC key")
    });
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

/// `scram.Client`.
pub struct Client {
    user: Vec<u8>,
    pass: Vec<u8>,
    step: u8,
    out: Vec<u8>,
    err: Option<String>,
    client_nonce: Vec<u8>,
    salted_pass: Vec<u8>,
    auth_msg: Vec<u8>,
}

impl Client {
    pub fn new(user: &str, pass: &str) -> Client {
        Client::new_bytes(user.as_bytes(), pass.as_bytes())
    }

    /// [`Client::new`] with Go's bytes (a password need not be UTF-8).
    pub fn new_bytes(user: &[u8], pass: &[u8]) -> Client {
        Client {
            user: user.to_vec(),
            pass: pass.to_vec(),
            step: 0,
            out: Vec::new(),
            err: None,
            client_nonce: Vec::new(),
            salted_pass: Vec::new(),
            auth_msg: Vec::new(),
        }
    }

    /// `SetNonce` (tests).
    pub fn set_nonce(&mut self, nonce: &[u8]) {
        self.client_nonce = nonce.to_vec();
    }

    pub fn out(&self) -> &[u8] {
        &self.out
    }

    pub fn err(&self) -> Option<&str> {
        self.err.as_deref()
    }

    /// `Step(in)`.
    pub fn step(&mut self, input: &[u8]) -> bool {
        self.out.clear();
        if self.step > 2 || self.err.is_some() {
            return false;
        }
        self.step += 1;
        let r = match self.step {
            1 => self.step1(),
            2 => self.step2(input),
            _ => self.step3(input),
        };
        if let Err(e) = r {
            self.err = Some(e);
        }
        self.step > 2 || self.err.is_some()
    }

    fn step1(&mut self) -> Result<(), String> {
        if self.client_nonce.is_empty() {
            let mut buf = [0u8; 16];
            getrandom::fill(&mut buf).map_err(|e| {
                format!("cannot read random SCRAM-SHA-256 nonce from operating system: {e}")
            })?;
            self.client_nonce = b64().encode(buf).into_bytes();
        }
        self.auth_msg.extend_from_slice(b"n=");
        for &b in &self.user {
            match b {
                b'=' => self.auth_msg.extend_from_slice(b"=3D"),
                b',' => self.auth_msg.extend_from_slice(b"=2C"),
                b => self.auth_msg.push(b),
            }
        }
        self.auth_msg.extend_from_slice(b",r=");
        self.auth_msg.extend_from_slice(&self.client_nonce);
        self.out.extend_from_slice(b"n,,");
        self.out.extend_from_slice(&self.auth_msg);
        Ok(())
    }

    fn step2(&mut self, input: &[u8]) -> Result<(), String> {
        self.auth_msg.push(b',');
        self.auth_msg.extend_from_slice(input);
        let fields: Vec<&[u8]> = input.split(|&b| b == b',').collect();
        if fields.len() != 3 {
            return Err(format!(
                "expected 3 fields in first SCRAM-SHA-256 server message, got {}: {}",
                fields.len(),
                q(input)
            ));
        }
        if !fields[0].starts_with(b"r=") || fields[0].len() < 2 {
            return Err(format!(
                "server sent an invalid SCRAM-SHA-256 nonce: {}",
                q(fields[0])
            ));
        }
        if !fields[1].starts_with(b"s=") || fields[1].len() < 6 {
            return Err(format!(
                "server sent an invalid SCRAM-SHA-256 salt: {}",
                q(fields[1])
            ));
        }
        if !fields[2].starts_with(b"i=") || fields[2].len() < 6 {
            return Err(format!(
                "server sent an invalid SCRAM-SHA-256 iteration count: {}",
                q(fields[2])
            ));
        }
        let server_nonce = fields[0][2..].to_vec();
        if !server_nonce.starts_with(&self.client_nonce) {
            return Err(format!(
                "server SCRAM-SHA-256 nonce is not prefixed by client nonce: got {}, want {}+\"...\"",
                q(&server_nonce),
                q(&self.client_nonce)
            ));
        }
        // Go's decoder skips '\r' and '\n'.
        let raw: Vec<u8> = fields[1][2..]
            .iter()
            .copied()
            .filter(|&b| b != b'\r' && b != b'\n')
            .collect();
        let salt = b64().decode(&raw).map_err(|_| {
            format!(
                "cannot decode SCRAM-SHA-256 salt sent by server: {}",
                q(fields[1])
            )
        })?;
        let iter_count = go_atoi(&fields[2][2..]).ok_or_else(|| {
            format!(
                "server sent an invalid SCRAM-SHA-256 iteration count: {}",
                q(fields[2])
            )
        })?;
        self.salt_password(&salt, iter_count);
        self.auth_msg.extend_from_slice(b",c=biws,r=");
        self.auth_msg.extend_from_slice(&server_nonce);
        self.out.extend_from_slice(b"c=biws,r=");
        self.out.extend_from_slice(&server_nonce);
        self.out.extend_from_slice(b",p=");
        let proof = self.client_proof();
        self.out.extend_from_slice(&proof);
        Ok(())
    }

    fn step3(&mut self, input: &[u8]) -> Result<(), String> {
        let fields: Vec<&[u8]> = input.split(|&b| b == b',').collect();
        let (mut isv, mut ise) = (false, false);
        if fields.len() == 1 {
            isv = fields[0].starts_with(b"v=");
            ise = fields[0].starts_with(b"e=");
        }
        if ise {
            return Err(format!(
                "SCRAM-SHA-256 authentication error: {}",
                crate::pq::go_text(&fields[0][2..])
            ));
        } else if !isv {
            return Err(format!(
                "unsupported SCRAM-SHA-256 final message from server: {}",
                q(input)
            ));
        }
        if self.server_signature() != fields[0][2..] {
            return Err(format!(
                "cannot authenticate SCRAM-SHA-256 server signature: {}",
                q(&fields[0][2..])
            ));
        }
        Ok(())
    }

    fn salt_password(&mut self, salt: &[u8], iter_count: i64) {
        // PBKDF2-HMAC-SHA256: the keyed state is built once (a long password is hashed
        // once, not on every iteration, so the time stays close to Go's under a
        // `connect_timeout` deadline).
        let keyed = <HmacSha256 as KeyInit>::new_from_slice(&self.pass)
            .unwrap_or_else(|_| <HmacSha256 as KeyInit>::new_from_slice(&[]).expect("empty key"));
        let mac = |parts: &[&[u8]]| {
            let mut m = keyed.clone();
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        };
        let mut ui = mac(&[salt, &[0, 0, 0, 1]]);
        let mut hi = ui.clone();
        let mut i = 1i64;
        while i < iter_count {
            ui = mac(&[&ui]);
            for (h, u) in hi.iter_mut().zip(&ui) {
                *h ^= u;
            }
            i += 1;
        }
        self.salted_pass = hi;
    }

    fn client_proof(&self) -> Vec<u8> {
        let client_key = hmac(&self.salted_pass, &[b"Client Key"]);
        let stored_key = Sha256::digest(&client_key).to_vec();
        let mut proof = hmac(&stored_key, &[&self.auth_msg]);
        for (p, k) in proof.iter_mut().zip(&client_key) {
            *p ^= k;
        }
        b64().encode(proof).into_bytes()
    }

    fn server_signature(&self) -> Vec<u8> {
        let server_key = hmac(&self.salted_pass, &[b"Server Key"]);
        let sig = hmac(&server_key, &[&self.auth_msg]);
        b64().encode(sig).into_bytes()
    }
}

/// Go `strconv.Atoi` (64-bit `int`), success only.
fn go_atoi(b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?;
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// lib/pq `md5s`: lower-case hex MD5.
pub fn md5s(s: &[u8]) -> String {
    use md5::Digest as _;
    let d = md5::Md5::digest(s);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7677's example exchange (user "user", password "pencil").
    #[test]
    fn rfc7677_exchange() {
        let mut c = Client::new("user", "pencil");
        c.set_nonce(b"rOprNGfwEbeRWgbNEkqO");
        c.step(b"");
        assert_eq!(c.out(), b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        c.step(b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096");
        assert_eq!(
            c.out(),
            &b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="[..]
        );
        c.step(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
        assert_eq!(c.err(), None);
    }

    #[test]
    fn errors_like_lib_pq() {
        let mut c = Client::new("u", "p");
        c.set_nonce(b"abc");
        c.step(b"");
        c.step(b"r=x,s=abcd");
        assert_eq!(
            c.err(),
            Some("expected 3 fields in first SCRAM-SHA-256 server message, got 2: \"r=x,s=abcd\"")
        );
        let mut c = Client::new("u", "p");
        c.set_nonce(b"abc");
        c.step(b"");
        c.step(b"r=xyz,s=abcdef,i=4096");
        assert_eq!(
            c.err(),
            Some(
                "server SCRAM-SHA-256 nonce is not prefixed by client nonce: got \"xyz\", want \"abc\"+\"...\""
            )
        );
        assert_eq!(md5s(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }
}
