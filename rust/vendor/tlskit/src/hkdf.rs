//! HKDF (RFC 5869) and the TLS 1.3 key-schedule helpers built on it.
//!
//! `HKDF-Expand-Label` and `Derive-Secret` are specified in RFC 9846, section 7.1 (which obsoletes
//! RFC 8446, where the same text is section 7.1). DTLS 1.3 uses the same construction with the label
//! prefix `dtls13` (RFC 9147, section 5.9); both prefixes are provided.

use crate::ct;
use crate::error::Error;
use crate::hash::{Digest, Hash, MAX_OUTPUT_LEN};
use crate::hmac::Hmac;

/// The `HkdfLabel` prefix for TLS 1.3 (RFC 9846, section 7.1): `tls13` and a trailing space.
pub const TLS13_PREFIX: &[u8] = b"tls13 ";

/// The `HkdfLabel` prefix for DTLS 1.3 (RFC 9147, section 5.9): `dtls13`, with no trailing space.
pub const DTLS13_PREFIX: &[u8] = b"dtls13";

/// HKDF-Extract (RFC 5869, section 2.2): `PRK = HMAC-Hash(salt, IKM)`.
///
/// An empty salt is the same as a salt of `Hash::OUTPUT_LEN` zero octets, because HMAC zero-pads
/// its key; this is the behaviour RFC 5869 asks for when no salt is provided.
#[must_use]
pub fn extract<H: Hash>(salt: &[u8], ikm: &[u8]) -> Digest {
    Hmac::<H>::mac(salt, ikm)
}

/// HKDF-Expand (RFC 5869, section 2.3): fill `okm` with output keying material.
///
/// # Errors
///
/// [`Error::Invalid`] when `prk` is shorter than the hash output, and [`Error::TooLong`] when `okm`
/// is longer than 255 times the hash output.
pub fn expand<H: Hash>(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
    if prk.len() < H::OUTPUT_LEN {
        return Err(Error::Invalid("HKDF PRK shorter than the hash output"));
    }
    if okm.len() > 255 * H::OUTPUT_LEN {
        return Err(Error::TooLong("HKDF output exceeds 255 hash blocks"));
    }
    let keyed = Hmac::<H>::new(prk);
    let mut prev: Option<Digest> = None;
    for (counter, chunk) in (1u8..=255).zip(okm.chunks_mut(H::OUTPUT_LEN)) {
        let mut m = keyed.clone();
        if let Some(t) = &prev {
            m.update(t.as_bytes());
        }
        m.update(info);
        m.update(&[counter]);
        let t = m.finalize();
        chunk.copy_from_slice(&t.as_bytes()[..chunk.len()]);
        prev = Some(t);
    }
    Ok(())
}

/// The largest encoded `HkdfLabel`: length (2), label length (1) and label (255), context length (1)
/// and context (255).
const MAX_INFO: usize = 2 + 1 + 255 + 1 + 255;

/// `HKDF-Expand-Label(Secret, Label, Context, Length)` with an explicit label prefix
/// (RFC 9846, section 7.1; [`TLS13_PREFIX`] or [`DTLS13_PREFIX`]). `out.len()` is `Length`.
///
/// # Errors
///
/// [`Error::Invalid`] when the prefixed label is shorter than 7 octets, [`Error::TooLong`] when the
/// prefixed label or the context exceeds 255 octets or `out` exceeds 65535, plus the errors of
/// [`expand`].
pub fn expand_label_with_prefix<H: Hash>(
    secret: &[u8],
    prefix: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let full = prefix.len() + label.len();
    if full < 7 {
        return Err(Error::Invalid("HkdfLabel label shorter than 7 octets"));
    }
    let (Ok(full_len), Ok(ctx_len), Ok(out_len)) = (
        u8::try_from(full),
        u8::try_from(context.len()),
        u16::try_from(out.len()),
    ) else {
        return Err(Error::TooLong("HkdfLabel field"));
    };
    let mut info = [0u8; MAX_INFO];
    info[..2].copy_from_slice(&out_len.to_be_bytes());
    info[2] = full_len;
    let mut at = 3;
    info[at..at + prefix.len()].copy_from_slice(prefix);
    at += prefix.len();
    info[at..at + label.len()].copy_from_slice(label);
    at += label.len();
    info[at] = ctx_len;
    at += 1;
    info[at..at + context.len()].copy_from_slice(context);
    at += context.len();
    expand::<H>(secret, &info[..at], out)
}

/// `HKDF-Expand-Label` for TLS 1.3 (prefix `tls13 `).
///
/// # Errors
///
/// As [`expand_label_with_prefix`].
pub fn expand_label<H: Hash>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    expand_label_with_prefix::<H>(secret, TLS13_PREFIX, label, context, out)
}

/// `Derive-Secret(Secret, Label, Messages)` where the caller has already computed
/// `Transcript-Hash(Messages)`; the result is `Hash.length` octets (RFC 9846, section 7.1).
///
/// # Errors
///
/// As [`expand_label`].
pub fn derive_secret<H: Hash>(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Digest, Error> {
    let mut out = [0u8; MAX_OUTPUT_LEN];
    let out = &mut out[..H::OUTPUT_LEN];
    let r = expand_label::<H>(secret, label, transcript_hash, out);
    let d = Digest::from_bytes(out);
    ct::zeroize(out);
    r.map(|()| d)
}

/// `Derive-Secret` hashing the concatenated handshake `messages` itself (use an empty slice for the
/// `""` messages of the `derived` and binder labels).
///
/// # Errors
///
/// As [`expand_label`].
pub fn derive_secret_from_messages<H: Hash>(
    secret: &[u8],
    label: &[u8],
    messages: &[u8],
) -> Result<Digest, Error> {
    derive_secret::<H>(secret, label, H::digest(messages).as_bytes())
}
