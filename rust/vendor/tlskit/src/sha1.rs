//! SHA-1 (FIPS 180-4, section 6.1).
//!
//! SHA-1 is broken for collision resistance. It is here for HMAC-SHA-1 record protection in legacy
//! cipher suites and for the TLS 1.0/1.1 era PRF components, not for signatures.

use crate::ct;
use crate::hash::{Block, Digest, Hash};

const IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// A streaming SHA-1 state.
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    block: Block<64>,
}

/// One SHA-1 round with the working variables passed by name; `$t` is the round number.
macro_rules! sha1_round {
    ($w:ident, $t:expr, $f:ident, $k:expr; $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {
        if $t >= 16 {
            $w[$t & 15] =
                ($w[($t + 13) & 15] ^ $w[($t + 8) & 15] ^ $w[($t + 2) & 15] ^ $w[$t & 15])
                    .rotate_left(1);
        }
        $e = $e
            .wrapping_add($a.rotate_left(5))
            .wrapping_add($f($b, $c, $d))
            .wrapping_add($k)
            .wrapping_add($w[$t & 15]);
        $b = $b.rotate_left(30);
    };
}

macro_rules! sha1_five {
    ($w:ident, $t:expr, $f:ident, $k:expr; $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {
        sha1_round!($w, $t, $f, $k; $a, $b, $c, $d, $e);
        sha1_round!($w, $t + 1, $f, $k; $e, $a, $b, $c, $d);
        sha1_round!($w, $t + 2, $f, $k; $d, $e, $a, $b, $c);
        sha1_round!($w, $t + 3, $f, $k; $c, $d, $e, $a, $b);
        sha1_round!($w, $t + 4, $f, $k; $b, $c, $d, $e, $a);
    };
}

fn f_ch(b: u32, c: u32, d: u32) -> u32 {
    d ^ (b & (c ^ d))
}
fn f_par(b: u32, c: u32, d: u32) -> u32 {
    b ^ c ^ d
}
fn f_maj(b: u32, c: u32, d: u32) -> u32 {
    (b & c) | (d & (b | c))
}

/// Compress every whole 64-octet block of `blocks` (its length is a multiple of 64) into `state`,
/// with a rolling 16-word schedule and rounds unrolled five at a time.
#[allow(
    clippy::many_single_char_names,
    reason = "FIPS 180-4 names the working variables a to e"
)]
fn compress(state: &mut [u32; 5], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let mut w = [0u32; 16];
        for (wi, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
            *wi = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for j in 0..4usize {
            sha1_five!(w, 5 * j, f_ch, 0x5a82_7999u32; a, b, c, d, e);
        }
        for j in 4..8usize {
            sha1_five!(w, 5 * j, f_par, 0x6ed9_eba1u32; a, b, c, d, e);
        }
        for j in 8..12usize {
            sha1_five!(w, 5 * j, f_maj, 0x8f1b_bcdcu32; a, b, c, d, e);
        }
        for j in 12..16usize {
            sha1_five!(w, 5 * j, f_par, 0xca62_c1d6u32; a, b, c, d, e);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
        ct::zeroize_u32(&mut w);
    }
}

impl Hash for Sha1 {
    const BLOCK_LEN: usize = 64;
    const OUTPUT_LEN: usize = 20;

    fn new() -> Self {
        Self {
            state: IV,
            block: Block::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.block.update(data, |b| compress(state, b));
    }

    fn finalize(mut self) -> Digest {
        let state = &mut self.state;
        self.block.finish(8, |b| compress(state, b));
        let mut out = [0u8; 20];
        for (o, w) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&w.to_be_bytes());
        }
        let d = Digest::from_bytes(&out);
        ct::zeroize(&mut out);
        d
    }
}

impl Drop for Sha1 {
    fn drop(&mut self) {
        ct::zeroize_u32(&mut self.state);
    }
}

/// SHA-1 of `data`.
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let d = Sha1::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(d.as_bytes());
    out
}
