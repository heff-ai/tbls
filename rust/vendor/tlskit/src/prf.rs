//! The TLS 1.2 pseudorandom function (RFC 5246, section 5).
//!
//! `PRF(secret, label, seed) = P_hash(secret, label + seed)` with
//! `P_hash(secret, seed) = HMAC(secret, A(1) + seed) + HMAC(secret, A(2) + seed) + ...`,
//! `A(0) = seed`, `A(i) = HMAC(secret, A(i-1))`. RFC 5246 is obsolete (RFC 9846 is current for TLS
//! 1.3 and keeps TLS 1.2 by reference), but the PRF is defined only there. Cipher suites that do not
//! name a PRF use SHA-256; the SHA-384 suites use [`Sha384`](crate::sha2::Sha384).

use crate::hash::Hash;
use crate::hmac::Hmac;

/// Fill `out` with `PRF(secret, label, seed)`, where the seed is the concatenation of `seeds`
/// (for example `server_random` then `client_random`). `label` is the ASCII label with no length
/// byte and no trailing NUL. An empty `out` produces nothing.
pub fn prf_parts<H: Hash>(secret: &[u8], label: &[u8], seeds: &[&[u8]], out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    let keyed = Hmac::<H>::new(secret);
    let seeded = |first: Option<&[u8]>| {
        let mut m = keyed.clone();
        if let Some(a) = first {
            m.update(a);
        }
        m.update(label);
        for s in seeds {
            m.update(s);
        }
        m
    };
    // A(1) = HMAC(secret, label + seed).
    let mut a = seeded(None).finalize();
    let n_chunks = out.len().div_ceil(H::OUTPUT_LEN);
    for (i, chunk) in out.chunks_mut(H::OUTPUT_LEN).enumerate() {
        let t = seeded(Some(a.as_bytes())).finalize();
        chunk.copy_from_slice(&t.as_bytes()[..chunk.len()]);
        if i + 1 < n_chunks {
            let mut m = keyed.clone();
            m.update(a.as_bytes());
            a = m.finalize();
        }
    }
}

/// Fill `out` with `PRF(secret, label, seed)` for a single seed slice.
pub fn prf<H: Hash>(secret: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) {
    prf_parts::<H>(secret, label, &[seed], out);
}
