//! Cipher block chaining over caller buffers (NIST SP 800-38A section 6.2), and the TLS 1.2 MAC-then-encrypt
//! padding helpers (RFC 5246 section 6.2.3.2).
//!
//! The CBC functions do no padding: the buffer length must be a whole number of blocks. The record layer
//! chooses the IV (RFC 5246 requires it unpredictable) and does the MAC.
//!
//! # Side channels (`Lucky13`)
//!
//! [`check_tls12_padding`] examines a fixed number of bytes whatever the padding length claims, and does not branch
//! on a padding byte. That removes the padding-oracle *timing* in this function. It does **not** remove the
//! `Lucky13` effect (Al-Fardan and Paterson, 2013): the number of compression-function calls in the HMAC depends on
//! the plaintext length that the padding implies, so a MAC implementation that hashes only that many bytes leaks it.
//! The caller must compute the MAC over a data-independent amount of input (or accept the leak), and must combine
//! the padding verdict and the MAC verdict before reporting one undifferentiated `bad_record_mac`. Preferring
//! AEAD suites (the `gcm` and `chacha` modules) or encrypt-then-MAC avoids the problem altogether.

use crate::{aes::Aes, ct, error::Error};

/// The CBC block length.
pub const BLOCK_LEN: usize = 16;

/// Blocks decrypted per batch (a multiple of the four bitsliced lanes).
const BATCH: usize = 32;

/// CBC-encrypts `buf` in place under `aes` with `iv`.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length of `buf` is a multiple of 16.
pub fn encrypt_in_place(aes: &Aes, iv: &[u8; 16], buf: &mut [u8]) -> Result<(), Error> {
    if buf.len() % BLOCK_LEN != 0 {
        return Err(Error::Invalid(
            "CBC length not a multiple of the block size",
        ));
    }
    let mut prev = *iv;
    for chunk in buf.chunks_exact_mut(BLOCK_LEN) {
        let Ok(block) = <&mut [u8; 16]>::try_from(chunk) else {
            continue; // unreachable: chunks_exact_mut yields 16 octets
        };
        for (b, p) in block.iter_mut().zip(&prev) {
            *b ^= p;
        }
        aes.encrypt_block(block);
        prev = *block;
    }
    Ok(())
}

/// CBC-decrypts `buf` in place under `aes` with `iv`.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length of `buf` is a multiple of 16.
pub fn decrypt_in_place(aes: &Aes, iv: &[u8; 16], buf: &mut [u8]) -> Result<(), Error> {
    if buf.len() % BLOCK_LEN != 0 {
        return Err(Error::Invalid(
            "CBC length not a multiple of the block size",
        ));
    }
    // Decryption has no chaining dependency between blocks, so decrypt a batch at once through the
    // four-lane `decrypt_blocks` and chain afterwards. The stack batch holds plaintext and is wiped.
    let mut prev = *iv;
    let mut cipher = [[0u8; 16]; BATCH];
    let mut plain = [[0u8; 16]; BATCH];
    for run in buf.chunks_mut(BLOCK_LEN * BATCH) {
        let n = run.len() / BLOCK_LEN;
        for ((c, p), src) in cipher
            .iter_mut()
            .zip(plain.iter_mut())
            .zip(run.chunks_exact(BLOCK_LEN))
        {
            c.copy_from_slice(src);
            p.copy_from_slice(src);
        }
        aes.decrypt_blocks(&mut plain[..n]);
        for ((p, c), dst) in plain[..n]
            .iter_mut()
            .zip(&cipher[..n])
            .zip(run.chunks_exact_mut(BLOCK_LEN))
        {
            for (b, x) in p.iter_mut().zip(&prev) {
                *b ^= x;
            }
            dst.copy_from_slice(p);
            prev = *c;
        }
    }
    for p in &mut plain {
        ct::zeroize(p);
    }
    Ok(())
}

/// The shortest TLS 1.2 padding for `len_before_padding` bytes (content plus MAC) and a block length.
///
/// Returns the value of the `padding_length` field, which is also the value of every padding byte; the padding
/// occupies that many bytes and the length byte follows, so the total appended is one more.
#[must_use]
pub const fn tls12_min_padding_len(len_before_padding: usize, block_len: usize) -> usize {
    let total = len_before_padding + 1;
    (block_len - total % block_len) % block_len
}

/// Fills `tail` with TLS 1.2 padding: every byte, including the final length byte, is `tail.len() - 1`.
///
/// # Errors
///
/// [`Error::Invalid`] unless `tail` is between 1 and 256 bytes long.
pub fn write_tls12_padding(tail: &mut [u8]) -> Result<(), Error> {
    let n = tail.len();
    if !(1..=256).contains(&n) {
        return Err(Error::Invalid("TLS padding length out of range"));
    }
    let value =
        u8::try_from(n - 1).map_err(|_| Error::Invalid("TLS padding length out of range"))?;
    tail.fill(value);
    Ok(())
}

/// The outcome of [`check_tls12_padding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tls12Padding {
    /// The padding length to strip, excluding the length byte. Zero when the padding was invalid, so that the
    /// caller goes on to compute a MAC as RFC 5246 section 6.2.3.2 advises ("assume a zero-length pad").
    pub padding_len: usize,
    /// Whether the padding was well formed. Do not branch on this before the MAC has been computed and compared.
    pub valid: bool,
}

impl Tls12Padding {
    /// The number of content bytes (before the MAC) left in a record of `record_len` decrypted bytes
    /// with a MAC of `mac_len` bytes, or `None` when the record is too short to hold the MAC and length byte.
    #[must_use]
    pub fn content_len(&self, record_len: usize, mac_len: usize) -> Option<usize> {
        record_len
            .checked_sub(1 + self.padding_len)?
            .checked_sub(mac_len)
    }
}

/// Mask of all ones when `a < b`, else zero, for values below `2^63`. The mask goes through
/// [`core::hint::black_box`] (best effort, as in [`crate::ct`]) so the optimiser does not turn it back into a
/// branch on the padding length. Not `const`: `black_box` is not `const` on the MSRV.
fn lt_mask(a: usize, b: usize) -> usize {
    // The borrow of `a - b` lands in the top bit.
    core::hint::black_box(0usize.wrapping_sub(a.wrapping_sub(b) >> (usize::BITS - 1)))
}

/// Checks the TLS 1.2 CBC padding of a decrypted record `plain` (content, MAC, padding, length byte).
///
/// The length of `plain` is public. The scan covers a fixed 255 padding positions (fewer only when the record is
/// shorter) and combines the bytes with masks, so neither the claimed padding length nor the byte values change
/// the control flow or the memory access pattern. See the module notes for what this does not cover (`Lucky13`).
#[must_use]
pub fn check_tls12_padding(plain: &[u8], mac_len: usize) -> Tls12Padding {
    let n = plain.len();
    if n < mac_len.saturating_add(1) {
        return Tls12Padding {
            padding_len: 0,
            valid: false,
        };
    }
    let pad_len = usize::from(plain[n - 1]);
    let max_pad = n - 1 - mac_len;
    // in_range is all ones when pad_len <= max_pad.
    let in_range = !lt_mask(max_pad, pad_len);
    let mut bad = 0u8;
    for i in 0..255usize {
        if i + 2 > n {
            break; // depends on the public length only
        }
        #[cfg(test)]
        probe::scanned();
        let byte = plain[n - 2 - i];
        let in_pad = lt_mask(i, pad_len); // all ones while i < pad_len
        let in_pad8 = u8::try_from(in_pad & 0xff).unwrap_or(0);
        let want = plain[n - 1];
        bad |= in_pad8 & (byte ^ want);
    }
    // bad == 0 -> all ones, else zero, without branching.
    let zero_mask = lt_mask(usize::from(bad), 1);
    let ok = in_range & zero_mask;
    Tls12Padding {
        padding_len: pad_len & ok,
        valid: ok != 0,
    }
}

/// Test-only instrumentation: how many padding positions [`check_tls12_padding`] looked at. The equal-work test of
/// the record layer (`record_tls12::tests::cbc_work_does_not_depend_on_the_padding`) reads it; it is not compiled
/// into the library.
#[cfg(test)]
pub(crate) mod probe {
    extern crate std;
    use core::cell::Cell;

    std::thread_local! {
        static SCANNED: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn scanned() {
        SCANNED.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn take_scanned() -> usize {
        SCANNED.with(|c| c.replace(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lt_mask_basics() {
        assert_eq!(lt_mask(1, 2), usize::MAX);
        assert_eq!(lt_mask(2, 2), 0);
        assert_eq!(lt_mask(3, 2), 0);
        assert_eq!(lt_mask(0, 0), 0);
    }

    #[test]
    fn min_padding_lengths() {
        // RFC 5246 section 6.2.3.2 example, block 8: 61 + 20 = 81 -> padding_length 6 (minimum).
        assert_eq!(tls12_min_padding_len(81, 8), 6);
        assert_eq!(tls12_min_padding_len(15, 16), 0);
        assert_eq!(tls12_min_padding_len(16, 16), 15);
        assert_eq!(tls12_min_padding_len(0, 16), 15);
    }
}
