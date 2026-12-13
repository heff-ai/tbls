//! Keying material exporters and channel bindings, as pure functions over secrets the engines pass in.
//!
//! - [`Tls12Exporter`]: RFC 5705 section 4, `PRF(master_secret, label, client_random + server_random
//!   [+ context_length + context])[length]`. An absent context and an empty context differ.
//! - [`Tls13Exporter`]: RFC 9846 section 7.5, `HKDF-Expand-Label(Derive-Secret(exporter_secret, label, ""),
//!   "exporter", Hash(context), length)`. An absent context and an empty context are the same value. Only the
//!   regular `exporter_secret` is accepted: the early exporter is deliberately not exposed.
//! - [`tls_server_end_point`], [`tls_unique`] and the `channel_binding` methods: RFC 5929 and RFC 9266.
//!
//! Checks applied to both versions (see `docs/notes/exporter.md`): the four labels the RFC 5705 registry
//! reserves are refused, a label must be 1 to 249 printable ASCII octets (249 is what `HkdfLabel` leaves after the
//! `tls13 ` prefix), the context is at most 65535 octets (the TLS 1.2 `uint16` length, kept for 1.3 because RFC
//! 9846 says the interface is unchanged), and the output is 1 to 65535 octets. TLS 1.3 output is further bounded
//! by HKDF to 255 times the hash length.
//!
//! A TLS 1.2 exporter refuses to run on a session without the extended master secret unless the caller opts in
//! (RFC 7627 section 5.4). Secrets are zeroized on drop (best effort, see [`ct`]) and never shown by `Debug`.

//!
//! # Example
//!
//! The values here are fixed for the example; a connection supplies its own secrets.
//!
//! ```
//! use tlskit::exporter::{Tls12Exporter, tls_server_end_point, CertSignatureHash};
//! use tlskit::sha2::Sha256;
//!
//! let master_secret = [0x11u8; 48];
//! let (client_random, server_random) = ([0x22u8; 32], [0x33u8; 32]);
//!
//! // A session with the extended main secret.
//! let ems = Tls12Exporter::<Sha256>::new(&master_secret, client_random, server_random, true);
//! let with = ems.export(b"EXPERIMENTAL demo", Some(b"ctx"), 32).unwrap();
//! let none = ems.export(b"EXPERIMENTAL demo", None, 32).unwrap();
//! let empty = ems.export(b"EXPERIMENTAL demo", Some(b""), 32).unwrap();
//! assert_ne!(none, empty, "an absent context and an empty context differ in TLS 1.2");
//! assert_ne!(with, none);
//! assert_eq!(ems.channel_binding().unwrap().len(), 32);
//!
//! // Without the extended main secret the exporter refuses, unless the caller opts in.
//! let classic = Tls12Exporter::<Sha256>::new(&master_secret, client_random, server_random, false);
//! assert!(classic.export(b"EXPERIMENTAL demo", None, 32).is_err());
//! assert!(classic.allow_without_extended_master_secret().export(b"EXPERIMENTAL demo", None, 32).is_ok());
//!
//! // `tls-server-end-point` is the hash of the leaf certificate's octets.
//! let digest = tls_server_end_point(b"leaf certificate DER", CertSignatureHash::Sha256);
//! assert_eq!(digest.len(), 32);
//! ```

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use crate::ct;
use crate::error::Error;
use crate::hash::{Digest, Hash};
use crate::hkdf;
use crate::prf;
use crate::sha2::{Sha224, Sha256, Sha384, Sha512};

/// Labels the RFC 5705 registry reserves "to avoid confusion" with RFC 5246 uses.
const RESERVED_LABELS: [&[u8]; 4] = [
    b"client finished",
    b"server finished",
    b"master secret",
    b"key expansion",
];
/// Longest exporter label.
pub const MAX_LABEL_LEN: usize = 249;
/// Longest context value.
pub const MAX_CONTEXT_LEN: usize = 65535;
/// Longest exporter output.
pub const MAX_OUTPUT_LEN: usize = 65535;
/// The `tls-exporter` label (RFC 9266 section 2).
pub const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// The `tls-exporter` binding length in octets (RFC 9266 section 2).
pub const CHANNEL_BINDING_LEN: usize = 32;

fn check(label: &[u8], context: &[u8], out_len: usize) -> Result<(), Error> {
    if label.is_empty() || !label.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(Error::Invalid("exporter label is not printable ASCII"));
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(Error::TooLong("exporter label"));
    }
    if RESERVED_LABELS.contains(&label) {
        return Err(Error::Invalid("exporter label is reserved"));
    }
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::TooLong("exporter context"));
    }
    if out_len == 0 {
        return Err(Error::Invalid("exporter length is zero"));
    }
    if out_len > MAX_OUTPUT_LEN {
        return Err(Error::TooLong("exporter length"));
    }
    Ok(())
}

/// The TLS 1.2 exporter of one session: master secret and both hello randoms. `H` is the hash of the session's
/// PRF ([`Sha256`] unless the cipher suite names SHA-384).
pub struct Tls12Exporter<H: Hash> {
    master_secret: Vec<u8>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    extended_master_secret: bool,
    legacy_ok: bool,
    _hash: PhantomData<fn() -> H>,
}

impl<H: Hash> Tls12Exporter<H> {
    /// Build the exporter. `extended_master_secret` says whether the session used RFC 7627.
    #[must_use]
    pub fn new(
        master_secret: &[u8],
        client_random: [u8; 32],
        server_random: [u8; 32],
        extended_master_secret: bool,
    ) -> Self {
        Self {
            master_secret: master_secret.to_vec(),
            client_random,
            server_random,
            extended_master_secret,
            legacy_ok: false,
            _hash: PhantomData,
        }
    }

    /// Allow exporting although the session lacks the extended master secret. RFC 7627 section 5.4 forbids
    /// exported keys for application-level authentication on such a session; use only for other purposes.
    #[must_use]
    pub fn allow_without_extended_master_secret(mut self) -> Self {
        self.legacy_ok = true;
        self
    }

    /// Fill `out` with the exporter value. `context` `None` is the no-context form (no length field in the seed);
    /// `Some(&[])` is the empty-context form and gives a different value.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without the extended master secret (unless opted in), [`Error::Invalid`] for a bad
    /// or reserved label or an empty `out`, [`Error::TooLong`] for an oversized label, context or `out`.
    pub fn export_into(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        if !self.extended_master_secret && !self.legacy_ok {
            return Err(Error::Unsupported(
                "exporter on a session without extended master secret",
            ));
        }
        check(label, context.unwrap_or(&[]), out.len())?;
        match context {
            None => prf::prf_parts::<H>(
                &self.master_secret,
                label,
                &[&self.client_random, &self.server_random],
                out,
            ),
            Some(c) => {
                // check() bounded the length by 65535.
                let len = u16::try_from(c.len()).map_err(|_| Error::TooLong("exporter context"))?;
                prf::prf_parts::<H>(
                    &self.master_secret,
                    label,
                    &[
                        &self.client_random,
                        &self.server_random,
                        &len.to_be_bytes(),
                        c,
                    ],
                    out,
                );
            }
        }
        Ok(())
    }

    /// As [`export_into`](Self::export_into), returning `length` octets.
    ///
    /// # Errors
    ///
    /// As [`export_into`](Self::export_into).
    pub fn export(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>, Error> {
        if length > MAX_OUTPUT_LEN {
            return Err(Error::TooLong("exporter length"));
        }
        let mut v = alloc::vec![0u8; length];
        self.export_into(label, context, &mut v)
            .inspect_err(|_| ct::zeroize(&mut v))?;
        Ok(v)
    }

    /// The `tls-exporter` channel binding of RFC 9266 (label `EXPORTER-Channel-Binding`, empty context, 32 octets).
    /// RFC 9266 defines it only with the extended master secret, so this ignores the legacy opt-in.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without the extended master secret.
    pub fn channel_binding(&self) -> Result<[u8; CHANNEL_BINDING_LEN], Error> {
        if !self.extended_master_secret {
            return Err(Error::Unsupported(
                "tls-exporter needs the extended master secret",
            ));
        }
        let mut out = [0u8; CHANNEL_BINDING_LEN];
        self.export_into(CHANNEL_BINDING_LABEL, Some(&[]), &mut out)?;
        Ok(out)
    }
}

impl<H: Hash> Drop for Tls12Exporter<H> {
    fn drop(&mut self) {
        ct::zeroize(&mut self.master_secret);
    }
}

impl<H: Hash> fmt::Debug for Tls12Exporter<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tls12Exporter(..)")
    }
}

/// The TLS 1.3 exporter of one connection, over its `exporter_secret`. `H` is the hash of the cipher suite.
pub struct Tls13Exporter<H: Hash> {
    exporter_secret: Vec<u8>,
    _hash: PhantomData<fn() -> H>,
}

impl<H: Hash> Tls13Exporter<H> {
    /// Build from the `exporter_secret` (not the early one).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the secret is not `H::OUTPUT_LEN` octets.
    pub fn new(exporter_secret: &[u8]) -> Result<Self, Error> {
        if exporter_secret.len() != H::OUTPUT_LEN {
            return Err(Error::Invalid("exporter_secret length"));
        }
        Ok(Self {
            exporter_secret: exporter_secret.to_vec(),
            _hash: PhantomData,
        })
    }

    /// Fill `out` with `TLS-Exporter(label, context, out.len())`; an absent context is the empty one.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad or reserved label or an empty `out`, [`Error::TooLong`] for an oversized
    /// label, context or `out` (also beyond 255 times the hash length).
    pub fn export_into(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        check(label, context, out.len())?;
        let inner = hkdf::derive_secret_from_messages::<H>(&self.exporter_secret, label, b"")?;
        let hashed = H::digest(context);
        hkdf::expand_label::<H>(inner.as_bytes(), b"exporter", hashed.as_bytes(), out)
    }

    /// As [`export_into`](Self::export_into), returning `length` octets.
    ///
    /// # Errors
    ///
    /// As [`export_into`](Self::export_into).
    pub fn export(&self, label: &[u8], context: &[u8], length: usize) -> Result<Vec<u8>, Error> {
        if length > MAX_OUTPUT_LEN {
            return Err(Error::TooLong("exporter length"));
        }
        let mut v = alloc::vec![0u8; length];
        self.export_into(label, context, &mut v)
            .inspect_err(|_| ct::zeroize(&mut v))?;
        Ok(v)
    }

    /// The `tls-exporter` channel binding of RFC 9266.
    ///
    /// # Errors
    ///
    /// Never in practice; the type is shared with [`export_into`](Self::export_into).
    pub fn channel_binding(&self) -> Result<[u8; CHANNEL_BINDING_LEN], Error> {
        let mut out = [0u8; CHANNEL_BINDING_LEN];
        self.export_into(CHANNEL_BINDING_LABEL, &[], &mut out)?;
        Ok(out)
    }
}

impl<H: Hash> Drop for Tls13Exporter<H> {
    fn drop(&mut self) {
        ct::zeroize(&mut self.exporter_secret);
    }
}

impl<H: Hash> fmt::Debug for Tls13Exporter<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tls13Exporter(..)")
    }
}

/// The hash function of a certificate's `signatureAlgorithm`, as RFC 5929 section 4.1 selects on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertSignatureHash {
    /// MD5 (the binding uses SHA-256).
    Md5,
    /// SHA-1 (the binding uses SHA-256).
    Sha1,
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// `tls-server-end-point` (RFC 5929 section 4.1): the hash of the server certificate, octet for octet as in the
/// Certificate message (`certificate_der` is the leaf, DER). MD5 and SHA-1 signatures select SHA-256, any other
/// single hash selects itself. A signature algorithm with no or several hashes is undefined by the RFC: the caller
/// must not call this (it is an error on the RFC's open erratum 9041, not read as normative). The binding bytes
/// are returned without the `tls-server-end-point:` prefix, which the RFC text read here does not define the use of.
#[must_use]
pub fn tls_server_end_point(certificate_der: &[u8], signature_hash: CertSignatureHash) -> Digest {
    match signature_hash {
        CertSignatureHash::Md5 | CertSignatureHash::Sha1 | CertSignatureHash::Sha256 => {
            Sha256::digest(certificate_der)
        }
        CertSignatureHash::Sha224 => Sha224::digest(certificate_der),
        CertSignatureHash::Sha384 => Sha384::digest(certificate_der),
        CertSignatureHash::Sha512 => Sha512::digest(certificate_der),
    }
}

/// `tls-unique` (RFC 5929 section 3.1): the first Finished message sent in the most recent handshake of the
/// connection (the Finished struct, that is `verify_data`; the client's for a full handshake, the server's for a
/// resumption). Defined for TLS 1.2 and earlier only: there is no TLS 1.3 form, use `channel_binding` there.
///
/// # Errors
///
/// [`Error::Unsupported`] when the session has no extended master secret (RFC 7627 section 5.4 says to disable
/// `tls-unique` for it), [`Error::Invalid`] for empty `first_finished_verify_data`.
pub fn tls_unique(
    first_finished_verify_data: &[u8],
    extended_master_secret: bool,
) -> Result<Vec<u8>, Error> {
    if !extended_master_secret {
        return Err(Error::Unsupported(
            "tls-unique on a session without extended master secret",
        ));
    }
    if first_finished_verify_data.is_empty() {
        return Err(Error::Invalid("empty Finished"));
    }
    Ok(first_finished_verify_data.to_vec())
}
