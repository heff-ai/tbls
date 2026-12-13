//! Enterprise Certificate Proxy client (`github.com/googleapis/enterprise-certificate-proxy`
//! v0.3.23 `client`): the signer program named by `libs.ecp` in `certificate_config.json`,
//! started with the configuration path as its argument, answering net/rpc (gob) calls on its
//! stdin/stdout (`EnterpriseCertSigner.CertificateChain`, `.Public`, `.Sign`).

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use crate::Ctx;
use crate::gojson::{FieldDef, StructDef, Ty};

/// `client.Cred` failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredError {
    /// `ErrCredUnavailable` (no configuration file, or no `libs.ecp`).
    Unavailable,
    /// Any other failure, Go's text.
    Go(String),
}

/// The digest's hash (`crypto.Hash` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// `crypto.Hash(0)` (a message signed unhashed, as Ed25519).
    None = 0,
    Sha1 = 3,
    Sha256 = 5,
    Sha384 = 6,
    Sha512 = 7,
    /// `crypto.MD5SHA1`: crypto/tls asks an RSA key for it in TLS 1.0 and 1.1.
    Md5Sha1 = 8,
}

impl Hash {
    fn size(self) -> usize {
        match self {
            Hash::None => 0,
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
            Hash::Md5Sha1 => 36,
        }
    }
}

/// `crypto.SignerOpts` as crypto/tls passes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOpts {
    /// A `crypto.Hash` (PKCS #1 v1.5, ECDSA).
    Hash(Hash),
    /// `&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}`.
    Pss(Hash),
}

/// The key type `client.Cred` accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Rsa,
    Ecdsa,
}

/// A key held by the signer (`client.Key`): the certificate chain and public key fetched at
/// `Cred`, private-key operations over the RPC connection.
pub struct Key {
    /// DER certificates, leaf first (`CertificateChain`).
    pub chain: Vec<Vec<u8>>,
    /// `Public` (PKIX DER).
    pub public_key: Vec<u8>,
    pub key_type: KeyType,
    conn: Mutex<RpcConn>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("chain", &self.chain.len())
            .field("key_type", &self.key_type)
            .finish()
    }
}

impl PartialEq for Key {
    fn eq(&self, o: &Key) -> bool {
        std::ptr::eq(self, o)
    }
}

impl Eq for Key {}

impl Key {
    /// `Key.Sign(nil, digest, opts)`.
    pub fn sign(&self, digest: &[u8], opts: SignOpts) -> Result<Vec<u8>, String> {
        let h = match opts {
            SignOpts::Hash(h) | SignOpts::Pss(h) => h,
        };
        if h != Hash::None && digest.len() != h.size() {
            return Err(format!(
                "digest length of {} bytes does not match Hash function size of {} bytes",
                digest.len(),
                h.size()
            ));
        }
        let mut c = self.conn.lock().map_err(|_| ERR_SHUTDOWN.to_string())?;
        c.call_sign(digest, opts)
    }

    /// The certificate gohttp presents with this key (`ecpSource.getClientCertificate`:
    /// `Certificate: key.CertificateChain(), PrivateKey: key`): crypto/tls's signatures
    /// are made by [`Key::sign`] over the signer connection.
    #[cfg(feature = "gohttp")]
    pub fn tls_certificate(self: &Arc<Self>) -> Result<gohttp::tls::Certificate, String> {
        let key = self.clone();
        gohttp::tls::Certificate::with_signer(
            self.chain.clone(),
            Arc::new(move |digest: &[u8], opts| key.sign(digest, SignOpts::from_tls(opts))),
        )
        .map_err(|e| match e {
            gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
        })
    }
}

#[cfg(feature = "gohttp")]
impl SignOpts {
    /// crypto/tls's `crypto.SignerOpts` for a signature scheme.
    pub fn from_tls(o: gohttp::tls::SignerOpts) -> SignOpts {
        use gohttp::tls::SignHash as H;
        let h = |h: H| match h {
            H::None => Hash::None,
            H::Sha1 => Hash::Sha1,
            H::Sha256 => Hash::Sha256,
            H::Sha384 => Hash::Sha384,
            H::Sha512 => Hash::Sha512,
            H::Md5Sha1 => Hash::Md5Sha1,
        };
        match o {
            gohttp::tls::SignerOpts::Hash(x) => SignOpts::Hash(h(x)),
            gohttp::tls::SignerOpts::Pss(x) => SignOpts::Pss(h(x)),
        }
    }
}

const fn f(name: &'static str, ty: Ty) -> FieldDef {
    FieldDef {
        name,
        ty,
        embedded_in: None,
    }
}

static LIBS: StructDef = StructDef {
    name: "Libs",
    type_string: "util.Libs",
    fields: &[f("ecp", Ty::Str)],
};

static ENTERPRISE_CERTIFICATE_CONFIG: StructDef = StructDef {
    name: "EnterpriseCertificateConfig",
    type_string: "util.EnterpriseCertificateConfig",
    fields: &[f("libs", Ty::Struct(&LIBS))],
};

/// `util.LoadSignerBinaryPath(path)`.
pub fn load_signer_binary_path(ctx: &Ctx, path: &str) -> Result<String, CredError> {
    if let Err(e) = std::fs::File::open(path) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Err(CredError::Unavailable);
        }
        return Err(CredError::Go(
            crate::gofs::read_file(path, None)
                .err()
                .map(|crate::gofs::FsError::Go(t)| t)
                .unwrap_or_else(|| e.to_string()),
        ));
    }
    let data = crate::gofs::read_file(path, None)
        .map_err(|crate::gofs::FsError::Go(t)| CredError::Go(t))?;
    let rec = crate::gojson::unmarshal_struct(&data, &ENTERPRISE_CERTIFICATE_CONFIG).map_err(
        |e| match e {
            crate::gojson::DecodeError::Go(t) | crate::gojson::DecodeError::Unsupported(t) => {
                CredError::Go(t)
            }
        },
    )?;
    let signer = rec.rec("libs").map(|l| l.str("ecp")).unwrap_or_default();
    if signer.is_empty() {
        return Err(CredError::Unavailable);
    }
    let home = crate::cert::guess_home_dir(ctx);
    Ok(signer.replace('~', &home).replace("$HOME", &home))
}

/// `client.Cred(path)` ("" = `GOOGLE_API_CERTIFICATE_CONFIG` or the default file): starts
/// the signer (`exec.Command(signer, path)`, stderr shared), then `CertificateChain` and
/// `Public`.
pub fn cred(ctx: &Ctx, path: &str) -> Result<Arc<Key>, CredError> {
    let path = crate::cert::config_file_path(ctx, path);
    let signer = load_signer_binary_path(ctx, &path)?;
    let start_err =
        |t: String| CredError::Go(format!("starting enterprise cert signer subprocess: {t}"));
    let resolved = goexec::command_path(&signer, &ctx.env.get("PATH")).map_err(|e| {
        start_err(match e {
            goexec::Error::Go(t) | goexec::Error::Unsupported(t) => t,
        })
    })?;
    let mut cmd = std::process::Command::new(&resolved);
    cmd.arg(&path)
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
    for e in goexec::go_environ(&goexec::startup_environ(), &ctx.env.setenv_overlay()) {
        let s = String::from_utf8_lossy(&e).into_owned();
        if let Some((k, v)) = s.split_once('=')
            && !k.is_empty()
        {
            cmd.env(k, v);
        }
    }
    let mut child = cmd.spawn().map_err(|e| {
        let t = e
            .raw_os_error()
            .and_then(|n| gosys::errno::errno_text(i64::from(n)))
            .unwrap_or_else(|| e.to_string());
        start_err(format!("fork/exec {resolved}: {t}"))
    })?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(start_err("no pipes".into()));
    };
    // The process stays up for the life of the key, as in Go (`Key.Close` is never called).
    std::mem::forget(child);
    let mut conn = RpcConn::new(Box::new(stdout), Box::new(stdin));
    let chain = conn
        .call_empty("EnterpriseCertSigner.CertificateChain")
        .and_then(|v| match v {
            GVal::List(l) => Ok(l
                .into_iter()
                .map(|b| match b {
                    GVal::Bytes(b) => b,
                    _ => Vec::new(),
                })
                .collect::<Vec<_>>()),
            _ => Err("gob: type mismatch".to_string()),
        })
        .map_err(|e| CredError::Go(format!("failed to retrieve certificate chain: {e}")))?;
    let public_key = conn
        .call_empty("EnterpriseCertSigner.Public")
        .and_then(|v| match v {
            GVal::Bytes(b) => Ok(b),
            _ => Err("gob: type mismatch".to_string()),
        })
        .map_err(|e| CredError::Go(format!("failed to retrieve public key: {e}")))?;
    let key_type = match spki_type(&public_key) {
        Err(e) => return Err(CredError::Go(format!("failed to parse public key: {e}"))),
        Ok(Spki::Rsa(modulus_bytes)) => {
            if modulus_bytes < 256 {
                return Err(CredError::Go(format!(
                    "RSA modulus size is less than 2048 bits: {}",
                    modulus_bytes * 8
                )));
            }
            KeyType::Rsa
        }
        Ok(Spki::Ecdsa) => KeyType::Ecdsa,
        Ok(Spki::Other(what)) => {
            return Err(CredError::Go(format!(
                "unsupported public key type: {what}"
            )));
        }
    };
    Ok(Arc::new(Key {
        chain,
        public_key,
        key_type,
        conn: Mutex::new(conn),
    }))
}

/// What `x509.ParsePKIXPublicKey` returned.
enum Spki {
    /// RSA, with the modulus size in bytes (`PublicKey.Size()`).
    Rsa(usize),
    Ecdsa,
    /// Another key type (Ed25519, X25519, ...).
    Other(String),
}

/// A DER TLV: (tag, contents, rest).
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)?;
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*b.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let body = b.get(hdr..hdr.checked_add(len)?)?;
    Some((tag, body, b.get(hdr + len..)?))
}

/// The algorithm and RSA modulus size of a SubjectPublicKeyInfo.
fn spki_type(b: &[u8]) -> Result<Spki, String> {
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    let malformed = || "x509: malformed public key".to_string();
    let (tag, spki, rest) = der(b).ok_or_else(malformed)?;
    if tag != 0x30 {
        return Err(malformed());
    }
    if !rest.is_empty() {
        return Err("x509: trailing data after ASN.1 of public-key".into());
    }
    let (_, alg, after) = der(spki).ok_or_else(malformed)?;
    let (_, oid, _) = der(alg).ok_or_else(malformed)?;
    let (_, bits, _) = der(after).ok_or_else(malformed)?;
    if oid == RSA {
        // BIT STRING: unused-bits byte, then RSAPublicKey SEQUENCE { modulus, exponent }.
        let (_, seq, _) = der(bits.get(1..).unwrap_or_default()).ok_or_else(malformed)?;
        let (_, n, _) = der(seq).ok_or_else(malformed)?;
        let n = match n.iter().position(|&c| c != 0) {
            Some(i) => n.get(i..).unwrap_or_default(),
            None => &[],
        };
        return Ok(Spki::Rsa(n.len()));
    }
    if oid == EC {
        return Ok(Spki::Ecdsa);
    }
    if oid == ED25519 {
        return Ok(Spki::Other("ed25519 key".into()));
    }
    Err("x509: unknown public key algorithm".into())
}

// ---- net/rpc over encoding/gob -------------------------------------------------------

/// `rpc.ErrShutdown`.
const ERR_SHUTDOWN: &str = "connection is shut down";

/// A decoded gob value.
#[derive(Debug, Clone, PartialEq)]
enum GVal {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Bytes(Vec<u8>),
    Str(String),
    List(Vec<GVal>),
    Struct(Vec<(String, GVal)>),
}

/// A received wire type.
#[derive(Debug, Clone)]
enum WireType {
    Struct(Vec<(String, i64)>),
    Slice(i64),
    Other,
}

fn enc_uint(out: &mut Vec<u8>, u: u64) {
    if u < 128 {
        out.push(u as u8);
        return;
    }
    let b = u.to_be_bytes();
    let skip = b.iter().take_while(|&&c| c == 0).count();
    let n = b.len() - skip;
    out.push((256 - n) as u8);
    out.extend_from_slice(b.get(skip..).unwrap_or_default());
}

fn enc_int(out: &mut Vec<u8>, i: i64) {
    let u = if i < 0 {
        ((!(i as u64)) << 1) | 1
    } else {
        (i as u64) << 1
    };
    enc_uint(out, u);
}

fn enc_str(out: &mut Vec<u8>, s: &[u8]) {
    enc_uint(out, s.len() as u64);
    out.extend_from_slice(s);
}

/// A field of a struct type definition: `fieldType{Name, Id}`.
fn enc_field(out: &mut Vec<u8>, name: &str, id: i64) {
    out.push(1);
    enc_str(out, name.as_bytes());
    out.push(1);
    enc_int(out, id);
    out.push(0);
}

/// `wireType{StructT: &structType{CommonType{Name, Id}, Field}}` for type `id`.
fn struct_def(id: i64, name: &str, fields: &[(&str, i64)]) -> Vec<u8> {
    let mut p = Vec::new();
    enc_int(&mut p, -id);
    p.push(3); // StructT
    p.push(1); // CommonType
    if name.is_empty() {
        p.push(2);
    } else {
        p.push(1);
        enc_str(&mut p, name.as_bytes());
        p.push(1);
    }
    enc_int(&mut p, id);
    p.push(0);
    if !fields.is_empty() {
        p.push(1);
        enc_uint(&mut p, fields.len() as u64);
        for (n, t) in fields {
            enc_field(&mut p, n, *t);
        }
    }
    p.push(0);
    p.push(0);
    p
}

const T_BYTES: i64 = 5;
const T_STRING: i64 = 6;
const T_UINT: i64 = 3;
const T_INT: i64 = 2;
const T_INTERFACE: i64 = 8;
const ID_REQUEST: i64 = 64;
const ID_EMPTY: i64 = 65;
const ID_SIGN_ARGS: i64 = 66;
const ID_PSS: i64 = 67;

/// A gob stream reader.
struct GobReader {
    r: Box<dyn Read + Send>,
    types: std::collections::HashMap<i64, WireType>,
}

struct Buf<'a> {
    b: &'a [u8],
}

impl Buf<'_> {
    fn byte(&mut self) -> Result<u8, String> {
        let (&c, rest) = self
            .b
            .split_first()
            .ok_or("gob: decoding past end of buffer")?;
        self.b = rest;
        Ok(c)
    }
    fn uint(&mut self) -> Result<u64, String> {
        let c = self.byte()?;
        if c < 128 {
            return Ok(u64::from(c));
        }
        let n = 256 - usize::from(c);
        if n > 8 {
            return Err("gob: encoded unsigned integer out of range".into());
        }
        let mut u = 0u64;
        for _ in 0..n {
            u = (u << 8) | u64::from(self.byte()?);
        }
        Ok(u)
    }
    fn int(&mut self) -> Result<i64, String> {
        let u = self.uint()?;
        Ok(if u & 1 == 1 {
            !((u >> 1) as i64)
        } else {
            (u >> 1) as i64
        })
    }
    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let n = usize::try_from(self.uint()?).map_err(|_| "gob: length out of range")?;
        let b = self
            .b
            .get(..n)
            .ok_or("gob: decoding past end of buffer")?
            .to_vec();
        self.b = self.b.get(n..).unwrap_or_default();
        Ok(b)
    }
}

impl GobReader {
    fn message(&mut self) -> Result<Vec<u8>, String> {
        let mut first = [0u8; 1];
        self.read_exact(&mut first)?;
        let len = if first[0] < 128 {
            u64::from(first[0])
        } else {
            let n = 256 - usize::from(first[0]);
            let mut b = vec![0u8; n];
            self.read_exact(&mut b)?;
            b.iter().fold(0u64, |a, &c| (a << 8) | u64::from(c))
        };
        let len = usize::try_from(len).map_err(|_| "gob: length out of range")?;
        if len > 1 << 30 {
            return Err("gob: message too big".into());
        }
        let mut b = vec![0u8; len];
        self.read_exact(&mut b)?;
        Ok(b)
    }

    fn read_exact(&mut self, b: &mut [u8]) -> Result<(), String> {
        let mut got = 0;
        while got < b.len() {
            match self.r.read(b.get_mut(got..).unwrap_or_default()) {
                Ok(0) => return Err("unexpected EOF".into()),
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    /// The next value (type definitions before it are recorded).
    fn value(&mut self) -> Result<GVal, String> {
        loop {
            let m = self.message()?;
            let mut b = Buf { b: &m };
            let id = b.int()?;
            if id < 0 {
                let wt = self.wire_type(&mut b)?;
                self.types.insert(-id, wt);
                continue;
            }
            return match self.types.get(&id) {
                Some(WireType::Struct(_)) => self.decode(&mut b, id),
                _ => {
                    // A singleton: field delta 0, then the value.
                    if b.uint()? != 0 {
                        return Err(
                            "gob: decode: corrupted data: non-zero delta for singleton".into()
                        );
                    }
                    self.decode(&mut b, id)
                }
            };
        }
    }

    /// A `wireType` value (encoding/gob's type definitions): `ArrayT`, `SliceT`, `StructT`,
    /// `MapT`, `GobEncoderT`, `BinaryMarshalerT`, `TextMarshalerT` (fields 0..6), each a
    /// struct whose field 0 is the embedded `CommonType{Name, Id}`.
    fn wire_type(&self, b: &mut Buf<'_>) -> Result<WireType, String> {
        let mut out = WireType::Other;
        let mut field: i64 = -1;
        loop {
            let d = b.uint()?;
            if d == 0 {
                return Ok(out);
            }
            field += d as i64;
            let ints = |b: &mut Buf<'_>, out: &mut Vec<(i64, i64)>| -> Result<(), String> {
                // The type struct: CommonType (field 0), then integer fields (Elem, Len,
                // Key) or, for StructT, the field list (field 1).
                let mut f: i64 = -1;
                loop {
                    let d = b.uint()?;
                    if d == 0 {
                        return Ok(());
                    }
                    f += d as i64;
                    if f == 0 {
                        common_type(b)?;
                    } else {
                        out.push((f, b.int()?));
                    }
                }
            };
            match field {
                1 => {
                    let mut v = Vec::new();
                    ints(b, &mut v)?;
                    let elem = v
                        .iter()
                        .find(|(f, _)| *f == 1)
                        .map(|(_, e)| *e)
                        .unwrap_or(0);
                    out = WireType::Slice(elem);
                }
                2 => {
                    let mut fields = Vec::new();
                    let mut f: i64 = -1;
                    loop {
                        let d = b.uint()?;
                        if d == 0 {
                            break;
                        }
                        f += d as i64;
                        if f == 0 {
                            common_type(b)?;
                        } else {
                            let n = b.uint()?;
                            for _ in 0..n {
                                fields.push(field_type(b)?);
                            }
                        }
                    }
                    out = WireType::Struct(fields);
                }
                _ => {
                    let mut v = Vec::new();
                    ints(b, &mut v)?;
                }
            }
        }
    }

    fn decode(&self, b: &mut Buf<'_>, id: i64) -> Result<GVal, String> {
        match id {
            1 => Ok(GVal::Bool(b.uint()? != 0)),
            T_INT => Ok(GVal::Int(b.int()?)),
            T_UINT => Ok(GVal::Uint(b.uint()?)),
            T_BYTES => Ok(GVal::Bytes(b.bytes()?)),
            T_STRING => Ok(GVal::Str(String::from_utf8_lossy(&b.bytes()?).into_owned())),
            _ => match self.types.get(&id).cloned() {
                Some(WireType::Slice(elem)) => {
                    let n = b.uint()?;
                    let mut v = Vec::new();
                    for _ in 0..n {
                        v.push(self.decode(b, elem)?);
                    }
                    Ok(GVal::List(v))
                }
                Some(WireType::Struct(fields)) => {
                    let mut v = Vec::new();
                    let mut f: i64 = -1;
                    loop {
                        let d = b.uint()?;
                        if d == 0 {
                            return Ok(GVal::Struct(v));
                        }
                        f += d as i64;
                        let (name, t) = fields
                            .get(usize::try_from(f).unwrap_or(usize::MAX))
                            .cloned()
                            .ok_or("gob: field number out of range")?;
                        v.push((name, self.decode(b, t)?));
                    }
                }
                _ => Err(format!("gob: unknown type id {id}")),
            },
        }
    }
}

/// `CommonType{Name string; Id typeId}` (a nested struct value).
fn common_type(b: &mut Buf<'_>) -> Result<(String, i64), String> {
    let (mut name, mut id) = (String::new(), 0);
    let mut f: i64 = -1;
    loop {
        let d = b.uint()?;
        if d == 0 {
            return Ok((name, id));
        }
        f += d as i64;
        match f {
            0 => name = String::from_utf8_lossy(&b.bytes()?).into_owned(),
            1 => id = b.int()?,
            _ => return Err("gob: decode: corrupted data: CommonType field".into()),
        }
    }
}

/// `fieldType{Name string; Id typeId}`.
fn field_type(b: &mut Buf<'_>) -> Result<(String, i64), String> {
    common_type(b)
}

/// The client end of the signer connection (`rpc.Client` with gob).
struct RpcConn {
    r: GobReader,
    w: Box<dyn Write + Send>,
    seq: u64,
    sent: [bool; 4],
}

impl RpcConn {
    fn new(r: Box<dyn Read + Send>, w: Box<dyn Write + Send>) -> RpcConn {
        RpcConn {
            r: GobReader {
                r,
                types: std::collections::HashMap::new(),
            },
            w,
            seq: 0,
            sent: [false; 4],
        }
    }

    fn message(out: &mut Vec<u8>, payload: &[u8]) {
        enc_uint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    /// The request header (`rpc.Request{ServiceMethod, Seq}`), with its type the first time.
    fn header(&mut self, out: &mut Vec<u8>, method: &str) {
        if !self.sent[0] {
            self.sent[0] = true;
            Self::message(
                out,
                &struct_def(
                    ID_REQUEST,
                    "Request",
                    &[("ServiceMethod", T_STRING), ("Seq", T_UINT)],
                ),
            );
        }
        let mut p = Vec::new();
        enc_int(&mut p, ID_REQUEST);
        p.push(1);
        enc_str(&mut p, method.as_bytes());
        if self.seq > 0 {
            p.push(1);
            enc_uint(&mut p, self.seq);
        }
        p.push(0);
        Self::message(out, &p);
        self.seq += 1;
    }

    fn send(&mut self, out: &[u8]) -> Result<(), String> {
        self.w
            .write_all(out)
            .and_then(|()| self.w.flush())
            .map_err(|_| ERR_SHUTDOWN.to_string())
    }

    /// Reads the response header and body: the reply, or the server's error text.
    fn reply(&mut self) -> Result<GVal, String> {
        let h = self.r.value()?;
        let err = match &h {
            GVal::Struct(f) => f
                .iter()
                .find(|(n, _)| n == "Error")
                .and_then(|(_, v)| match v {
                    GVal::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_default(),
            _ => return Err("gob: type mismatch in decoder".into()),
        };
        let body = self.r.value()?;
        if !err.is_empty() {
            return Err(err);
        }
        Ok(body)
    }

    /// `Call(method, struct{}{}, &reply)`.
    fn call_empty(&mut self, method: &str) -> Result<GVal, String> {
        let mut out = Vec::new();
        self.header(&mut out, method);
        if !self.sent[1] {
            self.sent[1] = true;
            Self::message(&mut out, &struct_def(ID_EMPTY, "", &[]));
        }
        let mut p = Vec::new();
        enc_int(&mut p, ID_EMPTY);
        p.push(0);
        Self::message(&mut out, &p);
        self.send(&out)?;
        self.reply()
    }

    /// `Call("EnterpriseCertSigner.Sign", SignArgs{Digest, Opts}, &signed)`.
    fn call_sign(&mut self, digest: &[u8], opts: SignOpts) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.header(&mut out, "EnterpriseCertSigner.Sign");
        if !self.sent[2] {
            self.sent[2] = true;
            Self::message(
                &mut out,
                &struct_def(
                    ID_SIGN_ARGS,
                    "SignArgs",
                    &[("Digest", T_BYTES), ("Opts", T_INTERFACE)],
                ),
            );
        }
        let mut p = Vec::new();
        enc_int(&mut p, ID_SIGN_ARGS);
        p.push(1);
        enc_str(&mut p, digest);
        p.push(1);
        match opts {
            SignOpts::Hash(h) => {
                enc_str(&mut p, b"crypto.Hash");
                enc_int(&mut p, T_UINT);
                let mut v = vec![0u8];
                enc_uint(&mut v, h as u64);
                enc_uint(&mut p, v.len() as u64);
                p.extend_from_slice(&v);
            }
            SignOpts::Pss(h) => {
                enc_str(&mut p, b"*rsa.PSSOptions");
                let mut v = Vec::new();
                enc_int(&mut v, ID_PSS);
                let mut val = vec![1u8];
                enc_int(&mut val, -1); // rsa.PSSSaltLengthEqualsHash
                val.push(1);
                enc_uint(&mut val, h as u64);
                val.push(0);
                enc_uint(&mut v, val.len() as u64);
                v.extend_from_slice(&val);
                if !self.sent[3] {
                    self.sent[3] = true;
                    p.extend_from_slice(&struct_def(
                        ID_PSS,
                        "PSSOptions",
                        &[("SaltLength", T_INT), ("Hash", T_UINT)],
                    ));
                    // The delimited value's count: the rest of the message.
                    enc_uint(&mut p, v.len() as u64 + 1);
                }
                p.extend_from_slice(&v);
            }
        }
        p.push(0);
        Self::message(&mut out, &p);
        self.send(&out)?;
        match self.reply()? {
            GVal::Bytes(b) => Ok(b),
            _ => Err("gob: type mismatch".into()),
        }
    }
}

#[cfg(all(test, feature = "gohttp"))]
mod tests {
    use super::*;

    /// crypto/tls's TLS 1.0/1.1 RSA request reaches the signer as `crypto.Hash(8)`
    /// (`crypto.MD5SHA1`, 36-byte digest), as Go's ECP client passes `opts` through (R2).
    #[test]
    fn md5sha1_from_tls() {
        use gohttp::tls::{SignHash, SignerOpts};
        assert_eq!(
            SignOpts::from_tls(SignerOpts::Hash(SignHash::Md5Sha1)),
            SignOpts::Hash(Hash::Md5Sha1)
        );
        assert_eq!(Hash::Md5Sha1 as u64, 8);
        assert_eq!(Hash::Md5Sha1.size(), 36);
        assert_eq!(
            SignOpts::from_tls(SignerOpts::Pss(SignHash::Sha256)),
            SignOpts::Pss(Hash::Sha256)
        );
    }
}
