//! MD5 (RFC 1321), for the TLS 1.0 and 1.1 pseudorandom function, Finished and signature hashes only.
//!
//! MD5 is broken for collision resistance and must never be used to produce a signature of the caller's choosing. It
//! is here because RFC 2246 section 5 and section 7.4.3 hard-code it into the handshake of TLS 1.0 and 1.1 (decision
//! D12 and the `legacy_tls` opt-in). Every input in that role (handshake transcript, randoms, HMAC keys derived from
//! a secret) is either public or goes through HMAC, so unlike the AES and SHA code this module makes **no**
//! constant-time claim for secret data beyond what [`Hmac`](crate::hmac::Hmac) needs: the compression function is
//! data-independent (no branch or table index on the input), which is what HMAC-MD5 over a secret key requires, but
//! nothing was measured. The algorithm is read from RFC 1321 section 3 and the reference implementation of its
//! appendix A; the vectors are its section A.5 (`docs/notes/legacy-tls.md`).
//!
//! The length is appended low-order octet first (RFC 1321 section 3.2), unlike the SHA family, so this module keeps
//! its own block buffer rather than [`crate::hash`]'s big-endian one.

use crate::ct;
use crate::hash::{Digest, Hash};

/// The sine table `T[1..=64]` (RFC 1321 section 3.4: `floor(2^32 * abs(sin(i)))`), as printed in the `FF`, `GG`, `HH`
/// and `II` calls of the appendix (a few of which drop a leading zero there, for example `0x2441453` is
/// `0x02441453`).
const T: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// The per-round shift amounts (`S11` to `S44` of the appendix).
const SHIFT: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

const IV: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// A streaming MD5 state.
#[derive(Clone)]
pub struct Md5 {
    state: [u32; 4],
    buf: [u8; 64],
    used: usize,
    total: u64,
}

#[allow(
    clippy::many_single_char_names,
    reason = "RFC 1321 names the registers a to d and the schedule x"
)]
fn compress(state: &mut [u32; 4], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (w, c) in x.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let [mut a, mut b, mut c, mut d] = *state;
        for i in 0..64usize {
            let (f, k) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((b & d) | (c & !d), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let s = SHIFT[i / 16][i % 4];
            let sum = a
                .wrapping_add(f)
                .wrapping_add(x[k])
                .wrapping_add(T[i])
                .rotate_left(s);
            // The register rotation of the appendix: the new `a` is `b + ...`, then (a, b, c, d) = (d, new, b, c).
            let new_b = b.wrapping_add(sum);
            a = d;
            d = c;
            c = b;
            b = new_b;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        ct::zeroize_u32(&mut x);
    }
}

impl Hash for Md5 {
    const BLOCK_LEN: usize = 64;
    const OUTPUT_LEN: usize = 16;

    fn new() -> Self {
        Self {
            state: IV,
            buf: [0; 64],
            used: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.used > 0 {
            let take = (64 - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                compress(&mut self.state, &self.buf);
                self.used = 0;
            }
        }
        let whole = data.len() - data.len() % 64;
        if whole > 0 {
            compress(&mut self.state, &data[..whole]);
            data = &data[whole..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finalize(mut self) -> Digest {
        let bits = self.total.wrapping_mul(8).to_le_bytes();
        self.buf[self.used] = 0x80;
        self.used += 1;
        if self.used > 56 {
            self.buf[self.used..].fill(0);
            compress(&mut self.state, &self.buf);
            self.used = 0;
        }
        self.buf[self.used..56].fill(0);
        self.buf[56..].copy_from_slice(&bits);
        compress(&mut self.state, &self.buf);
        let mut out = [0u8; 16];
        for (o, w) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        let d = Digest::from_bytes(&out);
        ct::zeroize(&mut out);
        d
    }
}

impl Drop for Md5 {
    fn drop(&mut self) {
        ct::zeroize_u32(&mut self.state);
        ct::zeroize(&mut self.buf);
    }
}

/// MD5 of `data`.
#[must_use]
pub fn md5(data: &[u8]) -> [u8; 16] {
    let d = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(d.as_bytes());
    out
}
