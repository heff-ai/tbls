//! SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and SHA-512/256 (FIPS 180-4, sections 6.2 to 6.7).
//!
//! The round constants and initial values below are the fractional parts of the cube and square roots
//! of the first primes (FIPS 180-4 sections 4.2.2, 4.2.3, 5.3.2 to 5.3.6). They were generated with
//! exact integer arithmetic rather than typed in, and the test vectors in `tests/hash.rs` fail if any
//! word is wrong. The SHA-512/t initial values come from the IV generation function of section 5.3.6
//! (SHA-512 with its IV xor 0xa5a5..., applied to the string "SHA-512/t"); a unit test below
//! recomputes them and compares.

use crate::ct;
use crate::hash::{Block, Digest, Hash};

const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

const IV256: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const IV224: [u32; 8] = [
    0xc105_9ed8,
    0x367c_d507,
    0x3070_dd17,
    0xf70e_5939,
    0xffc0_0b31,
    0x6858_1511,
    0x64f9_8fa7,
    0xbefa_4fa4,
];

const IV512: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const IV384: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

const IV512_256: [u64; 8] = [
    0x2231_2194_fc2b_f72c,
    0x9f55_5fa3_c84c_64c2,
    0x2393_b86b_6f53_b151,
    0x9638_7719_5940_eabd,
    0x9628_3ee2_a88e_ffe3,
    0xbe5e_1e25_5386_3992,
    0x2b01_99fc_2c85_b8aa,
    0x0eb7_2ddc_81c5_2ca2,
];

const IV512_224: [u64; 8] = [
    0x8c3d_37c8_1954_4da2,
    0x73e1_9966_89dc_d4d6,
    0x1dfa_b7ae_32ff_9c82,
    0x679d_d514_582f_9fcf,
    0x0f6d_2b69_7bd4_4da8,
    0x77e3_6f73_04c4_8942,
    0x3f9d_85a8_6a1d_36c8,
    0x1112_e6ad_91d6_92a1,
];

/// One SHA-2 round with the working variables passed by name, so that eight rounds in a row rotate the
/// names instead of moving the values (the rotation the standard does with `h = g; g = f; ...`).
macro_rules! sha2_round {
    ($s1:ident, $s0:ident; $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident; $k:expr, $w:expr) => {
        let t1 = $h
            .wrapping_add($s1($e))
            .wrapping_add($g ^ ($e & ($f ^ $g)))
            .wrapping_add($k)
            .wrapping_add($w);
        $d = $d.wrapping_add(t1);
        $h = t1
            .wrapping_add($s0($a))
            .wrapping_add(($a & $b) | ($c & ($a | $b)));
    };
}

/// Eight rounds starting at round `$t` (a multiple of 8), working on the message words `$w`.
macro_rules! sha2_eight {
    ($s1:ident, $s0:ident, $kk:ident, $w:ident, $t:expr; $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {
        sha2_round!($s1, $s0; $a, $b, $c, $d, $e, $f, $g, $h; $kk[$t], $w[$t & 15]);
        sha2_round!($s1, $s0; $h, $a, $b, $c, $d, $e, $f, $g; $kk[$t + 1], $w[($t + 1) & 15]);
        sha2_round!($s1, $s0; $g, $h, $a, $b, $c, $d, $e, $f; $kk[$t + 2], $w[($t + 2) & 15]);
        sha2_round!($s1, $s0; $f, $g, $h, $a, $b, $c, $d, $e; $kk[$t + 3], $w[($t + 3) & 15]);
        sha2_round!($s1, $s0; $e, $f, $g, $h, $a, $b, $c, $d; $kk[$t + 4], $w[($t + 4) & 15]);
        sha2_round!($s1, $s0; $d, $e, $f, $g, $h, $a, $b, $c; $kk[$t + 5], $w[($t + 5) & 15]);
        sha2_round!($s1, $s0; $c, $d, $e, $f, $g, $h, $a, $b; $kk[$t + 6], $w[($t + 6) & 15]);
        sha2_round!($s1, $s0; $b, $c, $d, $e, $f, $g, $h, $a; $kk[$t + 7], $w[($t + 7) & 15]);
    };
}

fn big_s1_256(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
fn big_s0_256(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
fn small_s0_256(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
fn small_s1_256(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
fn big_s1_512(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}
fn big_s0_512(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}
fn small_s0_512(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}
fn small_s1_512(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

/// Compress every whole 64-octet block of `blocks` (its length is a multiple of 64) into `state`.
///
/// The message schedule is a rolling 16-word window and the 64 rounds are unrolled eight at a time, so
/// nothing is copied and no table is indexed by data.
#[allow(
    clippy::many_single_char_names,
    reason = "FIPS 180-4 names the working variables a to h"
)]
fn compress256(state: &mut [u32; 8], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let mut w = [0u32; 16];
        for (wi, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
            *wi = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        sha2_eight!(big_s1_256, big_s0_256, K256, w, 0; a, b, c, d, e, f, g, h);
        sha2_eight!(big_s1_256, big_s0_256, K256, w, 8; a, b, c, d, e, f, g, h);
        for base in [16usize, 32, 48] {
            for i in 0..16 {
                w[i] = w[i]
                    .wrapping_add(small_s0_256(w[(i + 1) & 15]))
                    .wrapping_add(w[(i + 9) & 15])
                    .wrapping_add(small_s1_256(w[(i + 14) & 15]));
            }
            sha2_eight!(big_s1_256, big_s0_256, K256, w, base; a, b, c, d, e, f, g, h);
            sha2_eight!(big_s1_256, big_s0_256, K256, w, base + 8; a, b, c, d, e, f, g, h);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
        ct::zeroize_u32(&mut w);
    }
}

/// Compress every whole 128-octet block of `blocks` into `state` (see [`compress256`]).
#[allow(
    clippy::many_single_char_names,
    reason = "FIPS 180-4 names the working variables a to h"
)]
fn compress512(state: &mut [u64; 8], blocks: &[u8]) {
    for block in blocks.chunks_exact(128) {
        let mut w = [0u64; 16];
        for (wi, chunk) in w.iter_mut().zip(block.chunks_exact(8)) {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            *wi = u64::from_be_bytes(b);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        sha2_eight!(big_s1_512, big_s0_512, K512, w, 0; a, b, c, d, e, f, g, h);
        sha2_eight!(big_s1_512, big_s0_512, K512, w, 8; a, b, c, d, e, f, g, h);
        for base in [16usize, 32, 48, 64] {
            for i in 0..16 {
                w[i] = w[i]
                    .wrapping_add(small_s0_512(w[(i + 1) & 15]))
                    .wrapping_add(w[(i + 9) & 15])
                    .wrapping_add(small_s1_512(w[(i + 14) & 15]));
            }
            sha2_eight!(big_s1_512, big_s0_512, K512, w, base; a, b, c, d, e, f, g, h);
            sha2_eight!(big_s1_512, big_s0_512, K512, w, base + 8; a, b, c, d, e, f, g, h);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
        ct::zeroize_u64(&mut w);
    }
}

#[derive(Clone)]
struct Core256 {
    state: [u32; 8],
    block: Block<64>,
}

impl Core256 {
    const fn new(iv: [u32; 8]) -> Self {
        Self {
            state: iv,
            block: Block::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.block.update(data, |b| compress256(state, b));
    }

    /// Pad, compress and return the first `n` octets of the big-endian state.
    fn finish(&mut self, n: usize) -> Digest {
        let state = &mut self.state;
        self.block.finish(8, |b| compress256(state, b));
        let mut out = [0u8; 32];
        for (o, w) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&w.to_be_bytes());
        }
        let d = Digest::from_bytes(&out[..n]);
        ct::zeroize(&mut out);
        d
    }
}

impl Drop for Core256 {
    fn drop(&mut self) {
        ct::zeroize_u32(&mut self.state);
    }
}

#[derive(Clone)]
struct Core512 {
    state: [u64; 8],
    block: Block<128>,
}

impl Core512 {
    const fn new(iv: [u64; 8]) -> Self {
        Self {
            state: iv,
            block: Block::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.block.update(data, |b| compress512(state, b));
    }

    fn finish(&mut self, n: usize) -> Digest {
        let state = &mut self.state;
        self.block.finish(16, |b| compress512(state, b));
        let mut out = [0u8; 64];
        for (o, w) in out.chunks_exact_mut(8).zip(self.state) {
            o.copy_from_slice(&w.to_be_bytes());
        }
        let d = Digest::from_bytes(&out[..n]);
        ct::zeroize(&mut out);
        d
    }
}

impl Drop for Core512 {
    fn drop(&mut self) {
        ct::zeroize_u64(&mut self.state);
    }
}

macro_rules! sha2 {
    ($(#[$doc:meta])* $name:ident, $core:ident, $iv:expr, $block:expr, $out:expr) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name($core);

        impl Hash for $name {
            const BLOCK_LEN: usize = $block;
            const OUTPUT_LEN: usize = $out;

            fn new() -> Self {
                Self($core::new($iv))
            }

            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }

            fn finalize(mut self) -> Digest {
                self.0.finish($out)
            }
        }
    };
}

sha2!(
    /// A streaming SHA-224 state (FIPS 180-4, section 6.3).
    Sha224,
    Core256,
    IV224,
    64,
    28
);
sha2!(
    /// A streaming SHA-256 state (FIPS 180-4, section 6.2).
    Sha256,
    Core256,
    IV256,
    64,
    32
);
sha2!(
    /// A streaming SHA-384 state (FIPS 180-4, section 6.5).
    Sha384,
    Core512,
    IV384,
    128,
    48
);
sha2!(
    /// A streaming SHA-512 state (FIPS 180-4, section 6.4).
    Sha512,
    Core512,
    IV512,
    128,
    64
);
sha2!(
    /// A streaming SHA-512/224 state (FIPS 180-4, section 6.6).
    Sha512_224,
    Core512,
    IV512_224,
    128,
    28
);
sha2!(
    /// A streaming SHA-512/256 state (FIPS 180-4, section 6.7).
    Sha512_256,
    Core512,
    IV512_256,
    128,
    32
);

/// SHA-224 of `data`.
#[must_use]
pub fn sha224(data: &[u8]) -> [u8; 28] {
    let mut out = [0u8; 28];
    out.copy_from_slice(Sha224::digest(data).as_bytes());
    out
}

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(Sha256::digest(data).as_bytes());
    out
}

/// SHA-384 of `data`.
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(Sha384::digest(data).as_bytes());
    out
}

/// SHA-512 of `data`.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(Sha512::digest(data).as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recompute the SHA-512/t initial values with the generation function of FIPS 180-4 5.3.6
    /// and compare them with the constants above.
    fn iv_for(t: &[u8]) -> [u64; 8] {
        let mut core = Core512::new(IV512.map(|w| w ^ 0xa5a5_a5a5_a5a5_a5a5));
        core.update(b"SHA-512/");
        core.update(t);
        let d = core.finish(64);
        let mut iv = [0u64; 8];
        for (w, c) in iv.iter_mut().zip(d.as_bytes().chunks_exact(8)) {
            let mut b = [0u8; 8];
            b.copy_from_slice(c);
            *w = u64::from_be_bytes(b);
        }
        iv
    }

    #[test]
    fn sha512_t_ivs_match_the_generation_function() {
        assert_eq!(iv_for(b"256"), IV512_256);
        assert_eq!(iv_for(b"224"), IV512_224);
    }
}
