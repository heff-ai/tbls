//! go-mssqldb v1.11.2 `integratedauth/ntlm` (the default integrated authentication provider
//! on Linux and macOS, used for `DOMAIN\user` logins), with RustCrypto's MD4, MD5, HMAC and
//! DES.

use des::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use hmac::{Hmac, Mac};
use md4::{Digest, Md4};
use md5::Md5;
use schema_rs::{Error, Result};

const NEGOTIATE_MESSAGE: u32 = 1;
const CHALLENGE_MESSAGE: u32 = 2;
const AUTHENTICATE_MESSAGE: u32 = 3;

const NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NEGOTIATE_NTLM: u32 = 0x0000_0200;
const NEGOTIATE_OEM_DOMAIN_SUPPLIED: u32 = 0x0000_1000;
const NEGOTIATE_OEM_WORKSTATION_SUPPLIED: u32 = 0x0000_2000;
const NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
const NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
const NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;

const NEGOTIATE_FLAGS: u32 = NEGOTIATE_UNICODE
    | NEGOTIATE_NTLM
    | NEGOTIATE_OEM_DOMAIN_SUPPLIED
    | NEGOTIATE_OEM_WORKSTATION_SUPPLIED
    | NEGOTIATE_ALWAYS_SIGN
    | NEGOTIATE_EXTENDED_SESSIONSECURITY;

const AV_PAIR_MSV_AV_CHANNEL_BINDINGS: u16 = 0x000A;

/// `ntlm.Auth`.
#[derive(Debug, Clone)]
pub(crate) struct Auth {
    pub(crate) domain: String,
    pub(crate) user_name: String,
    pub(crate) password: String,
    pub(crate) workstation: String,
    pub(crate) channel_binding: Vec<u8>,
}

/// `getAuth`: `DOMAIN\user`, or Go's error.
pub(crate) fn get_auth(user: &str, password: &str, workstation: &str) -> Result<Auth> {
    let Some((domain, user_name)) = user.split_once('\\') else {
        return Err(Error::Go(format!("ntlm : invalid username {user}")));
    };
    Ok(Auth {
        domain: domain.to_string(),
        user_name: user_name.to_string(),
        password: password.to_string(),
        workstation: workstation.to_string(),
        channel_binding: Vec::new(),
    })
}

/// `utf16le` (UTF-16 little endian).
fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn error_ntlm() -> Error {
    Error::Go("NTLM protocol error".into())
}

fn create_des_key(b: &[u8]) -> [u8; 8] {
    [
        b[0],
        (b[0] << 7) | (b[1] >> 1),
        (b[1] << 6) | (b[2] >> 2),
        (b[2] << 5) | (b[3] >> 3),
        (b[3] << 4) | (b[4] >> 4),
        (b[4] << 3) | (b[5] >> 5),
        (b[5] << 2) | (b[6] >> 6),
        b[6] << 1,
    ]
}

fn encrypt_des(key: &[u8], clear: &[u8]) -> [u8; 8] {
    let k = create_des_key(key);
    let cipher = des::Des::new(GenericArray::from_slice(&k));
    let mut block = GenericArray::clone_from_slice(&clear[..8]);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 8];
    out.copy_from_slice(&block);
    out
}

fn response(challenge: &[u8; 8], hash: &[u8; 21]) -> [u8; 24] {
    let mut r = [0u8; 24];
    r[..8].copy_from_slice(&encrypt_des(&hash[..7], challenge));
    r[8..16].copy_from_slice(&encrypt_des(&hash[7..14], challenge));
    r[16..].copy_from_slice(&encrypt_des(&hash[14..], challenge));
    r
}

/// Go `strings.ToUpper` (simple case mapping per rune).
fn go_to_upper(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let mut up = c.to_uppercase();
        match (up.next(), up.next()) {
            (Some(u), None) => out.push(u),
            _ if !c.is_ascii() => {
                return Err(Error::Unsupported(format!(
                    "strings.ToUpper of {c:?} (no single-rune upper case)"
                )));
            }
            _ => out.push(c),
        }
    }
    Ok(out)
}

fn lm_hash(password: &str) -> Result<[u8; 21]> {
    let mut lmpass = [0u8; 14];
    let up = go_to_upper(password)?;
    let n = up.len().min(14);
    lmpass[..n].copy_from_slice(&up.as_bytes()[..n]);
    let magic = b"KGS!@#$%";
    let mut hash = [0u8; 21];
    hash[..8].copy_from_slice(&encrypt_des(&lmpass[..7], magic));
    hash[8..16].copy_from_slice(&encrypt_des(&lmpass[7..], magic));
    Ok(hash)
}

fn ntlm_hash(password: &str) -> [u8; 21] {
    let mut hash = [0u8; 21];
    hash[..16].copy_from_slice(&Md4::digest(utf16le(password)));
    hash
}

fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length.
    let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn client_challenge() -> [u8; 8] {
    let mut n = [0u8; 8];
    n.copy_from_slice(&crate::tds::random_bytes(8));
    n
}

fn ntlm_session_response(nonce: &[u8; 8], challenge: &[u8; 8], password: &str) -> [u8; 24] {
    let mut h = Md5::new();
    h.update(challenge);
    h.update(nonce);
    let session = h.finalize();
    let mut hash = [0u8; 8];
    hash.copy_from_slice(&session[..8]);
    response(&hash, &ntlm_hash(password))
}

/// `getNTLMv2AndLMv2ResponsePayloads`; `timestamp` is `time.Now().UnixNano()`.
fn ntlmv2_payloads(
    user_domain: &str,
    username: &str,
    password: &str,
    challenge: &[u8; 8],
    nonce: &[u8; 8],
    target_info: &[u8],
    timestamp: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let hash = Md4::digest(utf16le(password));
    let user_and_target = utf16le(&(go_to_upper(username)? + user_domain));
    let v2hash = hmac_md5(&hash, &user_and_target);
    let mut blob = vec![0u8; 32 + target_info.len()];
    blob[..4].copy_from_slice(&0x0101_0000u32.to_be_bytes());
    blob[8..16].copy_from_slice(&timestamp.to_be_bytes());
    blob[16..24].copy_from_slice(nonce);
    blob[28..28 + target_info.len()].copy_from_slice(target_info);
    let mut cb = challenge.to_vec();
    cb.extend_from_slice(&blob);
    let mut nt = hmac_md5(&v2hash, &cb);
    nt.extend_from_slice(&blob);
    let mut cn = challenge.to_vec();
    cn.extend_from_slice(nonce);
    let mut lm = hmac_md5(&v2hash, &cn);
    lm.extend_from_slice(nonce);
    Ok((nt, lm))
}

/// `getNTLMv2TargetInfoFields`.
fn target_info_fields(m: &[u8]) -> Result<Vec<u8>> {
    let e = |len: usize, off: i64| {
        Error::Go(format!(
            "mssql: while parsing NTLMv2 type 2 message, length {len} too small for offset {off}"
        ))
    };
    let len = m.len();
    if len < 20 {
        return Err(e(len, 20));
    }
    let name_alloc = u16::from_le_bytes([m[14], m[15]]);
    let name_off = u32::from_le_bytes([m[16], m[17], m[18], m[19]]);
    let end = i64::from(name_off) + i64::from(name_alloc);
    if (len as i64) < end {
        return Err(e(len, end));
    }
    if len < 48 {
        return Err(e(len, 48));
    }
    let info_alloc = u16::from_le_bytes([m[42], m[43]]);
    if info_alloc < 4 {
        return Err(Error::Go(format!(
            "mssql: NTLMv2 type 2 message target information length {info_alloc} too small, minimum 4"
        )));
    }
    let info_off = u32::from_le_bytes([m[44], m[45], m[46], m[47]]);
    let end = i64::from(info_off) + i64::from(info_alloc);
    if (len as i64) < end {
        return Err(e(len, end));
    }
    Ok(m[info_off as usize..info_off as usize + usize::from(info_alloc)].to_vec())
}

impl Auth {
    /// `InitialBytes`: the NEGOTIATE message (domain and workstation as raw bytes).
    pub(crate) fn initial_bytes(&self) -> Vec<u8> {
        let (d, w) = (self.domain.as_bytes(), self.workstation.as_bytes());
        let mut msg = vec![0u8; 40 + d.len() + w.len()];
        msg[..8].copy_from_slice(b"NTLMSSP\0");
        put32(&mut msg, 8, NEGOTIATE_MESSAGE);
        put32(&mut msg, 12, NEGOTIATE_FLAGS);
        put16(&mut msg, 16, d.len() as u16);
        put16(&mut msg, 18, d.len() as u16);
        put32(&mut msg, 20, 40);
        put16(&mut msg, 24, w.len() as u16);
        put16(&mut msg, 26, w.len() as u16);
        put32(&mut msg, 28, (40 + d.len()) as u32);
        msg[40..40 + d.len()].copy_from_slice(d);
        msg[40 + d.len()..].copy_from_slice(w);
        msg
    }

    /// `NextBytes`: the AUTHENTICATE message answering a CHALLENGE.
    pub(crate) fn next_bytes(&self, b: &[u8]) -> Result<Vec<u8>> {
        if b.len() < 32 || &b[..8] != b"NTLMSSP\0" {
            return Err(error_ntlm());
        }
        if u32::from_le_bytes([b[8], b[9], b[10], b[11]]) != CHALLENGE_MESSAGE {
            return Err(error_ntlm());
        }
        let mut challenge = [0u8; 8];
        challenge.copy_from_slice(&b[24..32]);
        let flags = u32::from_le_bytes([b[20], b[21], b[22], b[23]]);
        let (lm, nt) = if flags & NEGOTIATE_EXTENDED_SESSIONSECURITY != 0 {
            let nonce = client_challenge();
            if flags & NEGOTIATE_TARGET_INFO != 0 {
                let mut info = target_info_fields(b)?;
                if !self.channel_binding.is_empty() {
                    info.truncate(info.len() - 4);
                    info.extend_from_slice(&AV_PAIR_MSV_AV_CHANNEL_BINDINGS.to_le_bytes());
                    info.extend_from_slice(&(self.channel_binding.len() as u16).to_le_bytes());
                    info.extend_from_slice(&self.channel_binding);
                    info.extend_from_slice(&[0, 0, 0, 0]);
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                let (nt, lm) = ntlmv2_payloads(
                    &self.domain,
                    &self.user_name,
                    &self.password,
                    &challenge,
                    &nonce,
                    &info,
                    now,
                )?;
                (lm, nt)
            } else {
                let mut lm = vec![0u8; 24];
                lm[..8].copy_from_slice(&nonce);
                let nt = ntlm_session_response(&nonce, &challenge, &self.password).to_vec();
                (lm, nt)
            }
        } else {
            (
                response(&challenge, &lm_hash(&self.password)?).to_vec(),
                response(&challenge, &ntlm_hash(&self.password)).to_vec(),
            )
        };
        Ok(build_response(
            &lm,
            &nt,
            flags,
            &self.domain,
            &self.workstation,
            &self.user_name,
        ))
    }
}

/// `buildNTLMResponsePayload`.
fn build_response(
    lm: &[u8],
    nt: &[u8],
    flags: u32,
    domain: &str,
    workstation: &str,
    user: &str,
) -> Vec<u8> {
    let (d, u, w) = (utf16le(domain), utf16le(user), utf16le(workstation));
    let (ll, nl, dl, ul, wl) = (lm.len(), nt.len(), d.len(), u.len(), w.len());
    let mut msg = vec![0u8; 88 + ll + nl + dl + ul + wl];
    msg[..8].copy_from_slice(b"NTLMSSP\0");
    put32(&mut msg, 8, AUTHENTICATE_MESSAGE);
    let mut field = |at: usize, len: usize, off: usize| {
        put16(&mut msg, at, len as u16);
        put16(&mut msg, at + 2, len as u16);
        put32(&mut msg, at + 4, off as u32);
    };
    field(12, ll, 88);
    field(20, nl, 88 + ll);
    field(28, dl, 88 + ll + nl);
    field(36, ul, 88 + ll + nl + dl);
    field(44, wl, 88 + ll + nl + dl + ul);
    field(52, 0, 88 + ll + nl + dl + ul + wl);
    put32(&mut msg, 60, flags);
    let mut at = 88;
    for part in [lm, nt, &d, &u, &w] {
        msg[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes() {
        // MS-NLMP 4.2.2.1.2 / 4.2.2.1.1 test vectors (password "Password").
        let nt = ntlm_hash("Password");
        assert_eq!(
            nt[..16],
            [
                0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca, 0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f,
                0xd8, 0x52
            ]
        );
        let lm = lm_hash("Password").unwrap();
        assert_eq!(
            lm[..16],
            [
                0xe5, 0x2c, 0xac, 0x67, 0x41, 0x9a, 0x9a, 0x22, 0x4a, 0x3b, 0x10, 0x8f, 0x3f, 0xa6,
                0xcb, 0x6d
            ]
        );
        // NTLMv1 response (MS-NLMP 4.2.2.2.1): server challenge 0123456789abcdef.
        let ch = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        assert_eq!(
            response(&ch, &nt)[..8],
            [0x67, 0xc4, 0x30, 0x11, 0xf3, 0x02, 0x98, 0xa2]
        );
    }

    #[test]
    fn negotiate_and_errors() {
        let a = get_auth("DOM\\u", "p", "ws").unwrap();
        let m = a.initial_bytes();
        assert_eq!(&m[40..], b"DOMws");
        assert_eq!(a.next_bytes(&[0; 10]).unwrap_err(), error_ntlm());
        assert_eq!(
            get_auth("u", "p", "w").unwrap_err(),
            Error::Go("ntlm : invalid username u".into())
        );
    }
}
