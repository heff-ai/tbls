//! The authenticated-encryption interface (the shape of RFC 5116 section 2, with caller buffers).
//!
//! Operations work in place and take the tag separately ([`Aead::seal_detached`], [`Aead::open_detached`]), or with
//! the tag at the end of the buffer ([`Aead::seal`], [`Aead::open`]), which is the TLS record layout. The nonce is
//! always supplied by the caller; building it (the TLS 1.2 explicit part, the TLS 1.3 sequence-number XOR) is the
//! record layer's business.
//!
//! On a failed [`Aead::open`] the buffer still holds the ciphertext: the tag is verified before any decryption, so
//! no unauthenticated plaintext is ever produced.

use crate::error::Error;

/// An AEAD algorithm keyed with a particular key.
pub trait Aead {
    /// The key length in bytes.
    fn key_len(&self) -> usize;
    /// The nonce length in bytes.
    fn nonce_len(&self) -> usize;
    /// The tag length in bytes.
    fn tag_len(&self) -> usize;

    /// Encrypts `data` in place and writes the authentication tag to `tag`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong nonce or tag length, [`Error::TooLong`] when `data` or `aad` exceeds the
    /// algorithm bound. On error `data` is unchanged.
    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error>;

    /// Verifies `tag` over `aad` and `data` and, only if it is correct, decrypts `data` in place.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong nonce or tag length or an authentication failure (the same error, so that
    /// the cause does not become an oracle), [`Error::TooLong`] for an over-long input. On error `data` is unchanged.
    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error>;

    /// Seals `buf`, whose last [`Aead::tag_len`] bytes are room for the tag and the rest is the plaintext.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `buf` is shorter than a tag, otherwise as [`Aead::seal_detached`].
    fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> Result<(), Error> {
        let n = buf
            .len()
            .checked_sub(self.tag_len())
            .ok_or(Error::Truncated)?;
        let (data, tag) = buf.split_at_mut(n);
        self.seal_detached(nonce, aad, data, tag)
    }

    /// Opens `buf`, ciphertext followed by the tag, and returns the plaintext length (the plaintext is the
    /// first that many bytes of `buf`).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `buf` is shorter than a tag, otherwise as [`Aead::open_detached`].
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> Result<usize, Error> {
        let n = buf
            .len()
            .checked_sub(self.tag_len())
            .ok_or(Error::Truncated)?;
        let (data, tag) = buf.split_at_mut(n);
        self.open_detached(nonce, aad, data, tag)?;
        Ok(n)
    }
}
