//! TLS 1.0 and TLS 1.1 record protection (RFC 2246 section 6.2.3, RFC 4346 section 6.2.3), AES in CBC mode with
//! HMAC-SHA-1, the only bulk cipher and MAC of the opt-in legacy engines (`tls10`).
//!
//! What differs from the TLS 1.2 record layer (`record_tls12`), and what is shared:
//!
//! * **The IV.** TLS 1.0 has no IV in the record: the first record is encrypted under an IV from the key block
//!   (RFC 2246 section 6.3) and every later record under the last ciphertext block of the one before (RFC 2246 section
//!   6.2.3.2, note). TLS 1.1 sends an explicit random IV in front of every record (RFC 4346 section 6.2.3.2), exactly
//!   as TLS 1.2 does. [`IvMode`] chooses.
//! * **The version field.** A protected record carries the negotiated version (`{3,1}` or `{3,2}`), not `{3,3}`, in
//!   its header and in the MAC input.
//! * **BEAST.** With the implicit IV of TLS 1.0 the sender writes application data as a record of one octet followed
//!   by a record with the rest (the 1/n-1 split). RFC 7457 section 2.3 (read) only names the attack and its cause, the
//!   predictable IV, and RFC 4346 section F.3 (read) says the explicit IV removes it; the split itself is a
//!   widely deployed sender-side mitigation that **no RFC read for this crate specifies**, so it is a documented
//!   choice here, on by default for TLS 1.0 and switchable with `LegacySender::set_split_application_data`. TLS 1.1
//!   does not need it.
//! * **Shared.** The MAC, the padding rule (every padding octet equals the padding length, RFC 2246 section 6.2.3.2
//!   and RFC 4346 section 6.2.3.2) and the data-independent decryption path that is this crate's answer to `Lucky13`
//!   (`record_tls12::open_cbc_body`): the same padding scan and the same up-to-256 candidate MAC computations run
//!   for every record whatever the padding claims, and every failure is one `bad_record_mac` (RFC 4346 section 1.1:
//!   `decryption_failed` MUST NOT be sent in 1.1; this crate uses `bad_record_mac` for 1.0 too, as the erratum
//!   to RFC 4346 recommends). The same statement about what that does not prove as in `record_tls12` applies.

use alloc::vec::Vec;

use crate::aes::Aes;
use crate::cbc;
use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::record::{
    ContentType, Entropy, MAX_PLAINTEXT_LEN, Received, TLS_HEADER_LEN, TLS12_MAX_CIPHERTEXT_LEN,
    parse_tls_header, put_tls_header,
};
use crate::record_tls12::{BAD_MAC, MacAlg, header13, hmac_dispatch, open_cbc_body};
use crate::sha1::Sha1;

/// How the CBC IV of a record is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IvMode {
    /// TLS 1.0: the previous record's last ciphertext block (the first record uses the key block IV).
    Implicit,
    /// TLS 1.1: a fresh random IV in front of every record.
    Explicit,
}

/// The keys of one direction.
pub(crate) struct LegacyKeys {
    pub(crate) mac_key: Vec<u8>,
    pub(crate) enc_key: Vec<u8>,
    /// The initial IV of TLS 1.0 (`client_write_IV` or `server_write_IV`); empty for TLS 1.1.
    pub(crate) iv: Vec<u8>,
}

impl Drop for LegacyKeys {
    fn drop(&mut self) {
        ct::zeroize(&mut self.mac_key);
        ct::zeroize(&mut self.enc_key);
        ct::zeroize(&mut self.iv);
    }
}

struct Cipher {
    aes: Aes,
    mac_key: Vec<u8>,
    /// The chaining IV of TLS 1.0 (unused in TLS 1.1).
    iv: [u8; 16],
}

impl Drop for Cipher {
    fn drop(&mut self) {
        ct::zeroize(&mut self.mac_key);
        ct::zeroize(&mut self.iv);
    }
}

impl Cipher {
    fn new(keys: &LegacyKeys, mode: IvMode) -> Result<Self> {
        let mut iv = [0u8; 16];
        match mode {
            IvMode::Implicit => {
                if keys.iv.len() != 16 {
                    return Err(Error::Invalid("TLS 1.0 needs a 16-octet initial IV"));
                }
                iv.copy_from_slice(&keys.iv);
            }
            IvMode::Explicit => {}
        }
        Ok(Self {
            aes: Aes::new(&keys.enc_key)?,
            mac_key: keys.mac_key.clone(),
            iv,
        })
    }
}

/// The sending half.
pub(crate) struct LegacySender {
    cipher: Option<Cipher>,
    seq: u64,
    /// The version of every record written once a version is known; before that, `plaintext_version`.
    version: u16,
    plaintext_version: u16,
    mode: IvMode,
    split: bool,
}

impl LegacySender {
    pub(crate) const fn new(mode: IvMode, version: u16) -> Self {
        Self {
            cipher: None,
            seq: 0,
            version,
            plaintext_version: version,
            mode,
            split: matches!(mode, IvMode::Implicit),
        }
    }

    /// Fixes the version and the IV mode once the `ServerHello` has been accepted: protected and later plaintext
    /// records carry `version` (the `ClientHello` record keeps the version it was written with), and the 1/n-1
    /// split of application data follows the mode (on for [`IvMode::Implicit`]).
    pub(crate) fn negotiate(&mut self, version: u16, mode: IvMode) {
        self.version = version;
        self.plaintext_version = version;
        self.mode = mode;
        self.split = matches!(mode, IvMode::Implicit);
    }

    /// Turns the 1/n-1 split of application data on or off (default on for [`IvMode::Implicit`]).
    pub(crate) fn set_split_application_data(&mut self, on: bool) {
        self.split = on;
    }

    pub(crate) fn install(&mut self, keys: &LegacyKeys) -> Result<()> {
        self.cipher = Some(Cipher::new(keys, self.mode)?);
        self.seq = 0;
        Ok(())
    }

    /// Fragments `data` into records and appends them to `out`; nothing is appended on error.
    pub(crate) fn write(
        &mut self,
        ct: ContentType,
        data: &[u8],
        out: &mut Vec<u8>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        if data.is_empty() && ct != ContentType::ApplicationData {
            return Err(Error::Invalid("zero-length fragment"));
        }
        let mut staged = Vec::with_capacity(data.len() + 64);
        if data.is_empty() {
            self.write_one(ct, &[], &mut staged, entropy)?;
        } else if ct == ContentType::ApplicationData
            && self.split
            && self.cipher.is_some()
            && data.len() > 1
        {
            self.write_one(ct, &data[..1], &mut staged, entropy)?;
            for chunk in data[1..].chunks(MAX_PLAINTEXT_LEN) {
                self.write_one(ct, chunk, &mut staged, entropy)?;
            }
        } else {
            for chunk in data.chunks(MAX_PLAINTEXT_LEN) {
                self.write_one(ct, chunk, &mut staged, entropy)?;
            }
        }
        out.extend_from_slice(&staged);
        Ok(())
    }

    fn write_one(
        &mut self,
        ct: ContentType,
        chunk: &[u8],
        out: &mut Vec<u8>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        let Some(cipher) = &mut self.cipher else {
            let len = u16::try_from(chunk.len()).map_err(|_| Error::TooLong("record"))?;
            put_tls_header(out, ct, self.plaintext_version, len);
            out.extend_from_slice(chunk);
            return Ok(());
        };
        if self.seq == u64::MAX {
            return Err(Error::TooLong("sequence number would wrap"));
        }
        let len = u16::try_from(chunk.len()).map_err(|_| Error::TooLong("record"))?;
        let header = header13(self.seq, ct, self.version, len);
        let mut frag = Vec::with_capacity(chunk.len() + 16 + 20 + 17);
        let iv = match self.mode {
            IvMode::Explicit => {
                let mut iv = [0u8; 16];
                entropy.fill(&mut iv);
                frag.extend_from_slice(&iv);
                iv
            }
            IvMode::Implicit => cipher.iv,
        };
        let start = frag.len();
        frag.extend_from_slice(chunk);
        let tag = hmac_dispatch(MacAlg::Sha1, &cipher.mac_key, &[&header, chunk]);
        frag.extend_from_slice(&tag[..MacAlg::Sha1.len()]);
        let pad = cbc::tls12_min_padding_len(chunk.len() + MacAlg::Sha1.len(), 16);
        let at = frag.len();
        frag.resize(at + pad + 1, 0);
        cbc::write_tls12_padding(&mut frag[at..])?;
        cbc::encrypt_in_place(&cipher.aes, &iv, &mut frag[start..])?;
        if self.mode == IvMode::Implicit {
            // The residue: the last ciphertext block is the next record's IV (RFC 2246 section 6.2.3.2).
            if let Some(last) = frag.last_chunk::<16>() {
                cipher.iv = *last;
            }
        }
        let flen = u16::try_from(frag.len()).map_err(|_| Error::TooLong("record"))?;
        put_tls_header(out, ct, self.version, flen);
        out.extend_from_slice(&frag);
        self.seq += 1;
        Ok(())
    }
}

/// The receiving half.
pub(crate) struct LegacyReceiver {
    cipher: Option<Cipher>,
    seq: u64,
    mode: IvMode,
    failed: Option<Error>,
    /// The version every record must carry once the `ServerHello` has been accepted; before that any `{3,x}`.
    negotiated: Option<u16>,
}

impl LegacyReceiver {
    pub(crate) const fn new(mode: IvMode) -> Self {
        Self {
            cipher: None,
            seq: 0,
            mode,
            failed: None,
            negotiated: None,
        }
    }

    /// Fixes the record version (and the IV mode, which follows from it) once the `ServerHello` has been accepted.
    pub(crate) fn set_negotiated(&mut self, version: u16, mode: IvMode) {
        self.negotiated = Some(version);
        self.mode = mode;
    }

    pub(crate) fn install(&mut self, keys: &LegacyKeys) -> Result<()> {
        self.cipher = Some(Cipher::new(keys, self.mode)?);
        self.seq = 0;
        Ok(())
    }

    /// Reads one record from the start of `input`; `Error::Truncated` when it is incomplete. Every other error is
    /// fatal and sticky.
    pub(crate) fn read(&mut self, input: &[u8]) -> Result<(Received, usize)> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        match self.read_inner(input) {
            Err(Error::Truncated) => Err(Error::Truncated),
            Err(e) => {
                self.failed = Some(e);
                Err(e)
            }
            ok => ok,
        }
    }

    fn read_inner(&mut self, input: &[u8]) -> Result<(Received, usize)> {
        let h = parse_tls_header(input)?;
        if let Some(v) = self.negotiated {
            if h.version != v {
                return Err(Error::Alert(Alert::ProtocolVersion));
            }
        }
        let len = usize::from(h.length);
        let limit = if self.cipher.is_some() {
            TLS12_MAX_CIPHERTEXT_LEN
        } else {
            MAX_PLAINTEXT_LEN
        };
        if len > limit {
            return Err(Error::Alert(Alert::RecordOverflow));
        }
        if self.cipher.is_none() && h.content_type == ContentType::ApplicationData {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        let end = TLS_HEADER_LEN + len;
        let fragment = input.get(TLS_HEADER_LEN..end).ok_or(Error::Truncated)?;
        let data = if let Some(cipher) = &mut self.cipher {
            if self.seq == u64::MAX {
                return Err(Error::Invalid("sequence number would wrap"));
            }
            let d = match self.mode {
                IvMode::Explicit => {
                    let Some((iv, body)) = fragment.split_first_chunk::<16>() else {
                        return Err(BAD_MAC);
                    };
                    open_cbc_body::<Sha1>(
                        &cipher.aes,
                        iv,
                        &cipher.mac_key,
                        self.seq,
                        h.content_type,
                        h.version,
                        body,
                    )?
                }
                IvMode::Implicit => {
                    let iv = cipher.iv;
                    // The residue is taken from the ciphertext as received, before it is decrypted.
                    let residue = fragment.last_chunk::<16>().copied();
                    let d = open_cbc_body::<Sha1>(
                        &cipher.aes,
                        &iv,
                        &cipher.mac_key,
                        self.seq,
                        h.content_type,
                        h.version,
                        fragment,
                    )?;
                    if let Some(r) = residue {
                        cipher.iv = r;
                    }
                    d
                }
            };
            self.seq += 1;
            if d.len() > MAX_PLAINTEXT_LEN {
                return Err(Error::Alert(Alert::RecordOverflow));
            }
            d
        } else {
            fragment.to_vec()
        };
        if data.is_empty() && h.content_type != ContentType::ApplicationData {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        Ok((
            Received {
                content_type: h.content_type,
                version: h.version,
                data,
            },
            end,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(mode: IvMode) -> LegacyKeys {
        LegacyKeys {
            mac_key: alloc::vec![7; 20],
            enc_key: alloc::vec![9; 16],
            iv: if mode == IvMode::Implicit {
                alloc::vec![3; 16]
            } else {
                Vec::new()
            },
        }
    }

    /// Plaintext application data is refused as soon as its header is in, before any engine looks at it.
    #[test]
    fn plaintext_application_data_is_refused_at_the_record_layer() {
        let mut rx = LegacyReceiver::new(IvMode::Explicit);
        assert_eq!(
            rx.read(&[23, 3, 2, 0, 1, 0x41]),
            Err(Error::Alert(Alert::UnexpectedMessage))
        );
        // And the refusal is sticky.
        assert_eq!(
            rx.read(&[22, 3, 2, 0, 1, 0x41]),
            Err(Error::Alert(Alert::UnexpectedMessage))
        );
    }

    /// The sender and the receiver agree in both modes over several records, including the 1/n-1 split, and a record
    /// that arrives in two pieces is waited for.
    #[test]
    fn the_two_halves_agree_in_both_modes() {
        for (mode, version) in [(IvMode::Implicit, 0x0301u16), (IvMode::Explicit, 0x0302)] {
            let mut tx = LegacySender::new(mode, version);
            let mut rx = LegacyReceiver::new(mode);
            tx.negotiate(version, mode);
            rx.set_negotiated(version, mode);
            tx.install(&keys(mode)).unwrap();
            rx.install(&keys(mode)).unwrap();
            let mut counter = 0u8;
            let mut entropy = |out: &mut [u8]| {
                for b in out {
                    counter = counter.wrapping_add(1);
                    *b = counter;
                }
            };
            let mut wire = Vec::new();
            for data in [&b"abc"[..], b"x", &[5u8; 100]] {
                tx.write(ContentType::ApplicationData, data, &mut wire, &mut entropy)
                    .unwrap();
            }
            // A record cut anywhere is waited for, not misread.
            let mut rx2 = LegacyReceiver::new(mode);
            rx2.set_negotiated(version, mode);
            rx2.install(&keys(mode)).unwrap();
            let first = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
            for cut in [0, 4, 5, first - 1] {
                assert_eq!(
                    rx2.read(&wire[..cut]).map(|_| ()),
                    Err(Error::Truncated),
                    "{mode:?} cut at {cut}"
                );
            }
            let mut got = Vec::new();
            let mut input = wire.clone();
            while !input.is_empty() {
                let (rec, used) = match rx.read(&input) {
                    Ok(x) => x,
                    Err(e) => panic!("{mode:?}: {e:?}"),
                };
                got.extend_from_slice(&rec.data);
                input.drain(..used);
            }
            let mut want = b"abcx".to_vec();
            want.extend_from_slice(&[5u8; 100]);
            assert_eq!(got, want, "{mode:?}");
        }
    }
}
