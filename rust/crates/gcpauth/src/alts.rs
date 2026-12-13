//! ALTS client (google.golang.org/grpc v1.84.0 `credentials/alts`): the handshake through the
//! ALTS handshaker service (`grpc.gcp.HandshakerService/DoHandshake` at
//! `metadata.google.internal.:8080`), and the `ALTSRP_GCM_AES128_REKEY` record protocol the
//! secured connection then speaks. DirectPath's connections to Google backends use it
//! (`credentials/google`: clusters that are not CFE clusters).

use std::io::{self, Read, Write};
use std::time::Instant;

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::h2bidi::{Channel, rpc_error};
use crate::pb::{Enc, Msg};

/// `hypervisorHandshakerServiceAddress` (without grpc-go's `dns:///`).
pub const HANDSHAKER_SERVICE_ADDRESS: &str = "metadata.google.internal.:8080";

/// `alts.ErrUntrustedPlatform`: ALTS off Compute Engine.
pub const UNTRUSTED_PLATFORM: &str = "ALTS: untrusted platform. ALTS is only supported on GCP";

const DO_HANDSHAKE: &str = "/grpc.gcp.HandshakerService/DoHandshake";
const REKEY_RECORD_PROTOCOL: &str = "ALTSRP_GCM_AES128_REKEY";
/// `frameLimit` of the handshake reads.
const FRAME_LIMIT: usize = 64 * 1024;
const MSG_LEN_FIELD: usize = 4;
const MSG_TYPE_FIELD: usize = 4;
const RECORD_LENGTH_LIMIT: u32 = 1024 * 1024;
const RECORD_DEFAULT_LENGTH: usize = 4 * 1024;
const RECORD_MSG_TYPE: u32 = 0x06;
const TAG_SIZE: usize = 16;

/// What the handshake reports about the peer (`authinfo.altsAuthInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthInfo {
    pub application_protocol: String,
    pub record_protocol: String,
    pub peer_service_account: String,
    pub local_service_account: String,
}

/// The handshaker service stream (one `DoHandshake` call).
pub trait HandshakerStream {
    fn send(&mut self, msg: &[u8]) -> Result<(), String>;
    fn recv(&mut self) -> Result<Vec<u8>, String>;
}

impl<S: Read + Write> HandshakerStream for Channel<S> {
    fn send(&mut self, msg: &[u8]) -> Result<(), String> {
        Channel::send(self, msg)
    }
    fn recv(&mut self) -> Result<Vec<u8>, String> {
        Channel::recv(self)
    }
}

/// `service.Dial(hsAddress)` + `DoHandshake`: an insecure HTTP/2 connection to the handshaker
/// service with the stream open. Errors are grpc-go's for the stream creation.
pub fn dial_handshaker(
    address: &str,
    deadline: Option<Instant>,
) -> Result<Channel<std::net::TcpStream>, String> {
    let fail = |t: String| format!("failed to establish stream to ALTS handshaker service: {t}");
    let timeout = deadline.map(|d| d.saturating_duration_since(Instant::now()));
    let tcp = gonet::Dialer {
        timeout,
        ..gonet::Dialer::default()
    }
    .dial("tcp", address)
    .map_err(|e| {
        fail(rpc_error(
            14,
            &format!("connection error: desc = \"transport: Error while dialing: {e}\""),
        ))
    })?;
    let mut ch = Channel::new(tcp, address, false).map_err(fail)?;
    ch.start(DO_HANDSHAKE, &[]).map_err(fail)?;
    Ok(ch)
}

fn version(major: u64, minor: u64) -> Enc {
    Enc::new().uint(1, major).uint(2, minor)
}

/// The RPC versions this client speaks (2.1 to 2.1).
fn rpc_versions() -> Enc {
    Enc::new().msg(1, &version(2, 1)).msg(2, &version(2, 1))
}

/// `HandshakerResp` fields the client reads.
struct Resp {
    out_frames: Vec<u8>,
    bytes_consumed: u64,
    result: Option<Vec<u8>>,
    status: Option<(u64, String)>,
}

fn parse_resp(b: &[u8]) -> Result<Resp, String> {
    let m = Msg::parse(b)?;
    let status = match m.bytes(4) {
        Some(s) => {
            let s = Msg::parse(s)?;
            Some((s.uint(1), s.string(2)))
        }
        None => None,
    };
    Ok(Resp {
        out_frames: m.bytes(1).unwrap_or_default().to_vec(),
        bytes_consumed: m.uint(2),
        result: m.bytes(3).map(<[u8]>::to_vec),
        status,
    })
}

fn access(hs: &mut dyn HandshakerStream, req: &Enc) -> Result<Resp, String> {
    hs.send(&req.0)
        .map_err(|e| format!("failed to send ALTS handshaker request: {e}"))?;
    let b = hs
        .recv()
        .map_err(|e| format!("failed to receive ALTS handshaker response: {e}"))?;
    parse_resp(&b)
}

fn identity_account(b: Option<&[u8]>) -> String {
    b.and_then(|b| Msg::parse(b).ok())
        .map(|m| m.string(1))
        .unwrap_or_default()
}

fn compare(a: (u64, u64), b: (u64, u64)) -> std::cmp::Ordering {
    a.cmp(&b)
}

fn read_version(b: Option<&[u8]>) -> (u64, u64) {
    b.and_then(|b| Msg::parse(b).ok())
        .map(|m| (m.uint(1), m.uint(2)))
        .unwrap_or((0, 0))
}

/// `altsHandshaker.ClientHandshake` + `altsTC.ClientHandshake`'s RPC version check:
/// `target_name` is the authority, `local_max_frame` [`local_max_frame_size`]. Returns the
/// secured connection.
pub fn client_handshake<S: Read + Write>(
    mut sock: S,
    hs: &mut dyn HandshakerStream,
    target_name: &str,
    local_max_frame: usize,
) -> Result<(Conn<S>, AuthInfo), String> {
    let start = Enc::new()
        .uint(1, 2) // HandshakeProtocol_ALTS
        .bytes_always(2, b"grpc")
        .bytes_always(3, REKEY_RECORD_PROTOCOL.as_bytes())
        .bytes(8, target_name.as_bytes())
        .msg(9, &rpc_versions());
    let mut resp = access(hs, &Enc::new().msg(1, &start))?;
    if let Some((code, details)) = &resp.status
        && *code != 0
    {
        return Err(details.clone());
    }
    // processUntilDone.
    let mut extra: Vec<u8> = Vec::new();
    let mut last_write = Instant::now();
    let mut buf = vec![0u8; FRAME_LIMIT];
    let result = loop {
        if !resp.out_frames.is_empty() {
            last_write = Instant::now();
            sock.write_all(&resp.out_frames)
                .and_then(|_| sock.flush())
                .map_err(|e| io_text(&e))?;
        }
        if let Some(r) = resp.result.take() {
            break r;
        }
        let n = match sock.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(io_text(&e)),
        };
        if resp.out_frames.is_empty() && n == 0 {
            return Err(
                "peer server is not responding and re-connection should be attempted.".into(),
            );
        }
        let mut p = std::mem::take(&mut extra);
        p.extend_from_slice(buf.get(..n).unwrap_or_default());
        let ms = u64::try_from(last_write.elapsed().as_millis()).unwrap_or(u64::MAX) & 0xffff_ffff;
        let next = Enc::new().bytes(1, &p).uint(2, ms);
        resp = access(hs, &Enc::new().msg(3, &next))?;
        if resp.bytes_consumed > p.len() as u64 {
            return Err("handshaker service consumed bytes value is out-of-bound".into());
        }
        extra = p.split_off(usize::try_from(resp.bytes_consumed).unwrap_or(p.len()));
    };
    let r = Msg::parse(&result)?;
    let record_protocol = r.string(2);
    if record_protocol != REKEY_RECORD_PROTOCOL {
        return Err(format!(
            "unknown resulted record protocol {record_protocol}"
        ));
    }
    let key = r.bytes(3).unwrap_or_default();
    let Some(key) = key.get(..44) else {
        // Go slices KeyData[:44] (a shorter key panics there); the record layer would
        // reject it anyway.
        return Err(format!(
            "protocol {REKEY_RECORD_PROTOCOL:?}: alts/conn: invalid key size {}",
            key.len()
        ));
    };
    let peer_max = usize::try_from(r.uint(8)).unwrap_or(usize::MAX);
    let max_frame = if peer_max > 0 {
        local_max_frame.min(peer_max)
    } else {
        local_max_frame
    };
    let conn = Conn::new(sock, key, extra, max_frame)?;
    // checkRPCVersions(local 2.1..2.1, peer).
    let pv = r.bytes(7).and_then(|b| Msg::parse(b).ok());
    let (pmax, pmin) = match &pv {
        Some(m) => (read_version(m.bytes(1)), read_version(m.bytes(2))),
        None => ((0, 0), (0, 0)),
    };
    let local = (2u64, 1u64);
    let max_common = if compare(local, pmax).is_gt() {
        pmax
    } else {
        local
    };
    let min_common = if compare(local, pmin).is_gt() {
        local
    } else {
        pmin
    };
    if pv.is_none() || compare(max_common, min_common).is_lt() {
        return Err(format!(
            "server-side RPC versions are not compatible with this client, local versions: {}, peer versions: {}",
            versions_text(local, local),
            if pv.is_some() {
                versions_text(pmax, pmin)
            } else {
                "<nil>".into()
            }
        ));
    }
    let info = AuthInfo {
        application_protocol: r.string(1),
        record_protocol,
        peer_service_account: identity_account(r.bytes(4)),
        local_service_account: identity_account(r.bytes(5)),
    };
    Ok((conn, info))
}

/// `%v` of an `RpcProtocolVersions` (prototext of the message).
fn versions_text(max: (u64, u64), min: (u64, u64)) -> String {
    format!(
        "max_rpc_version:{{major:{} minor:{}}} min_rpc_version:{{major:{} minor:{}}}",
        max.0, max.1, min.0, min.1
    )
}

/// `envconfig.ALTSMaxFrameSize`: `uint64FromEnv("GRPC_GO_EXPERIMENTAL_ALTS_MAX_FRAME_SIZE",
/// 4096, 4096, 512*1024)`.
pub fn local_max_frame_size(env: &dyn crate::Env) -> usize {
    let n = match env
        .get("GRPC_GO_EXPERIMENTAL_ALTS_MAX_FRAME_SIZE")
        .parse::<u64>()
    {
        Ok(n) => n.clamp(4096, 512 * 1024),
        Err(_) => 4096,
    };
    usize::try_from(n).unwrap_or(RECORD_DEFAULT_LENGTH)
}

fn io_text(e: &io::Error) -> String {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        "EOF".into()
    } else {
        e.to_string()
    }
}

/// One direction of `aes128gcmRekey`: the 12-byte counter (its low 8 bytes count, the top bit
/// of the last byte marks the server side) and the rekeying AEAD.
struct Direction {
    counter: [u8; 12],
    invalid: bool,
    kdf_key: [u8; 32],
    nonce_mask: [u8; 12],
    kdf_counter: Option<[u8; 6]>,
    aead: Option<Aes128Gcm>,
}

impl Direction {
    fn new(key: &[u8], server_bit: bool) -> Result<Direction, String> {
        let (kdf, mask) = key
            .split_at_checked(32)
            .ok_or("alts/conn: invalid key size")?;
        let mut counter = [0u8; 12];
        if server_bit {
            counter[11] = 0x80;
        }
        Ok(Direction {
            counter,
            invalid: false,
            kdf_key: kdf.try_into().map_err(|_| "alts/conn: invalid key size")?,
            nonce_mask: mask.try_into().map_err(|_| "alts/conn: invalid key size")?,
            kdf_counter: None,
            aead: None,
        })
    }

    /// `rekeyIfRequired` and the masked nonce.
    fn prepare(&mut self) -> Result<[u8; 12], String> {
        if self.invalid {
            return Err("invalid counter".into());
        }
        let mut kc = [0u8; 6];
        kc.copy_from_slice(self.counter.get(2..8).unwrap_or(&[0; 6]));
        if self.aead.is_none() || self.kdf_counter != Some(kc) {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.kdf_key)
                .map_err(|_| "alts/conn: invalid key size".to_string())?;
            mac.update(&kc);
            mac.update(&[0x01]);
            let k = mac.finalize().into_bytes();
            let aead = Aes128Gcm::new_from_slice(k.get(..16).unwrap_or_default())
                .map_err(|_| "alts/conn: invalid key size".to_string())?;
            self.aead = Some(aead);
            self.kdf_counter = Some(kc);
        }
        let mut n = [0u8; 12];
        for (i, b) in n.iter_mut().enumerate() {
            *b = self.counter.get(i).copied().unwrap_or(0)
                ^ self.nonce_mask.get(i).copied().unwrap_or(0);
        }
        Ok(n)
    }

    /// `Counter.Inc` with the 8-byte overflow length.
    fn inc(&mut self) {
        for i in 0..8 {
            if let Some(b) = self.counter.get_mut(i) {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    return;
                }
            }
        }
        self.invalid = true;
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = self.prepare()?;
        let aead = self.aead.as_ref().ok_or("alts: no key")?;
        let mut buf = plaintext.to_vec();
        let tag = aead
            .encrypt_inout_detached(&Nonce::from(nonce), &[], buf.as_mut_slice().into())
            .map_err(|_| "alts: encryption failed".to_string())?;
        buf.extend_from_slice(tag.as_slice());
        self.inc();
        Ok(buf)
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = self.prepare()?;
        let aead = self.aead.as_ref().ok_or("alts: no key")?;
        let Some(split) = ciphertext.len().checked_sub(TAG_SIZE) else {
            return Err("message authentication failed".into());
        };
        let (ct, tag) = ciphertext.split_at(split);
        let mut buf = ct.to_vec();
        let tag = Tag::try_from(tag).map_err(|_| "message authentication failed".to_string())?;
        aead.decrypt_inout_detached(&Nonce::from(nonce), &[], buf.as_mut_slice().into(), &tag)
            .map_err(|_| "message authentication failed".to_string())?;
        self.inc();
        Ok(buf)
    }
}

/// The ALTS record connection (`conn.conn`, client side).
pub struct Conn<S> {
    sock: S,
    out: Direction,
    inp: Direction,
    payload_limit: usize,
    /// Received bytes not yet framed.
    protected: Vec<u8>,
    /// Decrypted bytes not yet read.
    plain: Vec<u8>,
    plain_pos: usize,
}

impl<S> Conn<S> {
    fn new(sock: S, key: &[u8], protected: Vec<u8>, max_frame: usize) -> Result<Conn<S>, String> {
        let wrap = |e: String| format!("protocol {REKEY_RECORD_PROTOCOL:?}: {e}");
        // The client's out counter has no side bit; its in counter has the server's.
        let out = Direction::new(key, false).map_err(wrap)?;
        let inp = Direction::new(key, true).map_err(wrap)?;
        let overhead = MSG_LEN_FIELD + MSG_TYPE_FIELD + TAG_SIZE;
        let max_record = RECORD_DEFAULT_LENGTH.max(max_frame);
        Ok(Conn {
            sock,
            out,
            inp,
            payload_limit: max_record - overhead,
            protected,
            plain: Vec::new(),
            plain_pos: 0,
        })
    }

    /// The underlying connection.
    pub fn get_ref(&self) -> &S {
        &self.sock
    }
}

fn proto_err(t: String) -> io::Error {
    io::Error::other(t)
}

impl<S: Read> Conn<S> {
    /// Reads and decrypts one record into `plain`.
    fn fill(&mut self) -> io::Result<bool> {
        loop {
            if self.protected.len() >= MSG_LEN_FIELD {
                let mut l = [0u8; 4];
                l.copy_from_slice(self.protected.get(..4).unwrap_or(&[0; 4]));
                let length = u32::from_le_bytes(l);
                if length > RECORD_LENGTH_LIMIT {
                    return Err(proto_err(format!(
                        "received the frame length {length} larger than the limit {RECORD_LENGTH_LIMIT}"
                    )));
                }
                let total = MSG_LEN_FIELD + length as usize;
                if self.protected.len() >= total {
                    let frame: Vec<u8> = self.protected.drain(..total).collect();
                    let msg = frame.get(MSG_LEN_FIELD..).unwrap_or_default();
                    if msg.len() < MSG_TYPE_FIELD {
                        return Err(proto_err(format!(
                            "received frame with size {} which is shorter than message type field size {MSG_TYPE_FIELD}",
                            msg.len()
                        )));
                    }
                    let mut t = [0u8; 4];
                    t.copy_from_slice(msg.get(..4).unwrap_or(&[0; 4]));
                    let mt = u32::from_le_bytes(t);
                    if mt & 0xff != RECORD_MSG_TYPE {
                        return Err(proto_err(format!(
                            "received frame with incorrect message type {mt}, expected lower byte {RECORD_MSG_TYPE}"
                        )));
                    }
                    let pt = self
                        .inp
                        .open(msg.get(MSG_TYPE_FIELD..).unwrap_or_default())
                        .map_err(proto_err)?;
                    self.plain = pt;
                    self.plain_pos = 0;
                    return Ok(true);
                }
            }
            let mut chunk = [0u8; 32 * 1024 + 512];
            let n = self.sock.read(&mut chunk)?;
            if n == 0 {
                return Ok(false);
            }
            self.protected
                .extend_from_slice(chunk.get(..n).unwrap_or_default());
        }
    }
}

impl<S: Read> Read for Conn<S> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        while self.plain_pos >= self.plain.len() {
            if !self.fill()? {
                return Ok(0);
            }
        }
        let rest = self.plain.get(self.plain_pos..).unwrap_or_default();
        let n = rest.len().min(b.len());
        if let (Some(dst), Some(src)) = (b.get_mut(..n), rest.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.plain_pos += n;
        Ok(n)
    }
}

impl<S: Write> Write for Conn<S> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut out = Vec::with_capacity(b.len() + 64);
        for chunk in b.chunks(self.payload_limit.max(1)) {
            let ct = self.out.seal(chunk).map_err(proto_err)?;
            let len = u32::try_from(MSG_TYPE_FIELD + ct.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&RECORD_MSG_TYPE.to_le_bytes());
            out.extend_from_slice(&ct);
        }
        self.sock.write_all(&out)?;
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

impl gohttp::tls::Socket for Conn<gohttp::tls::TcpConn> {
    fn addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        self.sock.addrs()
    }
    fn set_read_timeout(&self, t: Option<std::time::Duration>) -> io::Result<()> {
        self.sock.set_read_timeout(t)
    }
    fn set_write_timeout(&self, t: Option<std::time::Duration>) -> io::Result<()> {
        self.sock.set_write_timeout(t)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A server-side record direction (out counter with the side bit) for round trips.
    fn server_out(key: &[u8]) -> Direction {
        Direction::new(key, true).unwrap()
    }

    #[test]
    fn record_round_trip_and_framing() {
        let key: Vec<u8> = (0u8..44).collect();
        // What the server sends, as grpc-go frames it.
        let mut srv = server_out(&key);
        let mut wire = Vec::new();
        for m in [&b"hello"[..], &[7u8; 5000][..]] {
            let ct = srv.seal(m).unwrap();
            wire.extend_from_slice(&((4 + ct.len()) as u32).to_le_bytes());
            wire.extend_from_slice(&6u32.to_le_bytes());
            wire.extend_from_slice(&ct);
        }
        let mut c = Conn::new(io::Cursor::new(wire), &key, Vec::new(), 4096).unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        assert_eq!(&got[..5], b"hello");
        assert_eq!(got.len(), 5005);
        // The client's writes: frames of at most 4096 bytes.
        let mut c = Conn::new(io::Cursor::new(Vec::new()), &key, Vec::new(), 0).unwrap();
        c.write_all(&[1u8; 5000]).unwrap();
        let w = c.sock.into_inner();
        let first = u32::from_le_bytes(w[..4].try_into().unwrap()) as usize;
        assert_eq!(first + 4, 4096);
        // The server opens them with its in direction (no side bit).
        let mut srv_in = Direction::new(&key, false).unwrap();
        let pt = srv_in.open(&w[8..4 + first]).unwrap();
        assert_eq!(pt.len(), 4096 - 24);
    }

    /// grpc-go's `Counter`: the low 8 bytes count; overflowing them invalidates the counter
    /// (the wire format itself is proved against grpc-go's ALTS server, `tests/dp_probe.rs`).
    #[test]
    fn rekey_counter_layout() {
        let mut d = Direction::new(&[0u8; 44], false).unwrap();
        for _ in 0..3 {
            d.inc();
        }
        assert_eq!(d.counter[0], 3);
        let mut d = Direction::new(&[0u8; 44], true).unwrap();
        d.counter[..8].copy_from_slice(&[0xff; 8]);
        d.inc();
        assert!(d.invalid);
        assert!(d.seal(b"x").is_err());
    }

    #[test]
    fn versions_text_as_prototext() {
        assert_eq!(
            versions_text((2, 1), (2, 1)),
            "max_rpc_version:{major:2 minor:1} min_rpc_version:{major:2 minor:1}"
        );
    }
}
