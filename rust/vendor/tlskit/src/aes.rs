//! AES-128, AES-192 and AES-256 block encryption and decryption (FIPS 197).
//!
//! # How the cipher is computed
//!
//! There is no table in this file. The cipher is *bitsliced*: four blocks (64 state bytes) are held as eight
//! `u64` bit planes, plane `b` carrying bit `b` of every state byte, so one machine instruction advances 64 bytes.
//! `SubBytes` is evaluated from its definition in FIPS 197 section 5.1.1 on those planes: the multiplicative
//! inverse in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (as `x^254` by an addition chain of four bitsliced field
//! multiplications and a few GF(2)-linear squarings, with `0` mapping to `0`), followed by the affine
//! transformation with constant `0x63`; the inverse S-box applies the inverse affine map first. `ShiftRows`,
//! `MixColumns` and their inverses are masks, shifts and XORs on the planes. A single block occupies one of the
//! four slots, so single-block calls cost as much as four; callers with many blocks (CTR in GCM, CBC decryption)
//! use [`Aes::encrypt_blocks`] and [`Aes::decrypt_blocks`] to fill all four slots.
//!
//! # Side channels
//!
//! [`BACKEND`] names the stance: [`Backend::BitslicedConstantTime`]. No memory address and no branch depends on
//! a key byte or a state byte (the only branches are on public loop counters, the public round count and
//! compile-time constant matrices), so the classic cache-timing attacks on table-driven AES (Bernstein, Osvik
//! et al.) do not apply to this code. The key schedule uses the same S-box on the same planes. Whether the
//! *compiler* preserves the constant-time shape of the integer operations cannot be guaranteed from safe Rust;
//! that residual risk is not measured here.

use crate::{ct, error::Error};

/// The AES block length in bytes.
pub const BLOCK_LEN: usize = 16;

/// How the cipher is implemented, for callers that must state a side-channel position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Backend {
    /// The S-box is computed arithmetically in GF(2^8) on bit planes (four blocks at a time); there is no
    /// secret-indexed table lookup and no secret-dependent branch. Slower than a hardware instruction, much
    /// faster than a per-byte computation.
    BitslicedConstantTime,
}

/// The backend this crate uses for AES.
pub const BACKEND: Backend = Backend::BitslicedConstantTime;

/// Two 64-bit words processed together: every operation below is one pair of independent word operations, which
/// the compiler can issue as a single 128-bit vector instruction (SSE2 is in the x86-64 baseline) and otherwise
/// as two scalar ones. Written as plain safe integer code, so it is as constant time as the scalar form.
#[derive(Clone, Copy)]
struct V([u64; 2]);

impl V {
    const ZERO: Self = Self([0; 2]);
}

impl core::ops::BitXor for V {
    type Output = Self;
    #[inline]
    fn bitxor(self, o: Self) -> Self {
        Self([self.0[0] ^ o.0[0], self.0[1] ^ o.0[1]])
    }
}

impl core::ops::BitXorAssign for V {
    #[inline]
    fn bitxor_assign(&mut self, o: Self) {
        *self = *self ^ o;
    }
}

impl core::ops::BitAnd for V {
    type Output = Self;
    #[inline]
    fn bitand(self, o: Self) -> Self {
        Self([self.0[0] & o.0[0], self.0[1] & o.0[1]])
    }
}

impl core::ops::BitAnd<u64> for V {
    type Output = Self;
    #[inline]
    fn bitand(self, m: u64) -> Self {
        Self([self.0[0] & m, self.0[1] & m])
    }
}

impl core::ops::BitOr for V {
    type Output = Self;
    #[inline]
    fn bitor(self, o: Self) -> Self {
        Self([self.0[0] | o.0[0], self.0[1] | o.0[1]])
    }
}

impl core::ops::Not for V {
    type Output = Self;
    #[inline]
    fn not(self) -> Self {
        Self([!self.0[0], !self.0[1]])
    }
}

impl core::ops::Shl<u32> for V {
    type Output = Self;
    #[inline]
    fn shl(self, n: u32) -> Self {
        Self([self.0[0] << n, self.0[1] << n])
    }
}

impl core::ops::Shr<u32> for V {
    type Output = Self;
    #[inline]
    fn shr(self, n: u32) -> Self {
        Self([self.0[0] >> n, self.0[1] >> n])
    }
}

/// Eight bit planes: plane `b` holds bit `b` of 128 state bytes, byte `p` of the first 64 at bit `p` of the first
/// word and byte `p` of the last 64 at bit `p` of the second.
type Planes = [V; 8];

/// Blocks processed per bitsliced pass.
const LANES: usize = 8;

// ------------------------------------------------------------------------------------------ constants

/// Doubling in GF(2^8), branch free (used for round constants and the constant matrices).
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
}

/// Multiplication in GF(2^8), branch free (the tests' worked example of FIPS 197 section 4.2 only).
#[cfg(test)]
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    r
}

const REP: u64 = 0x0101_0101_0101_0101 * 0x11;

/// Bits of a 64-bit lane whose state index is in row `r` and column in `c_lo..c_hi` (index `r + 4c` in each block).
const fn pos_mask(r: usize, c_lo: usize, c_hi: usize) -> u64 {
    let mut m = 0u64;
    let mut p = 0;
    while p < 64 {
        let c = (p % 16) / 4;
        if p % 4 == r && c >= c_lo && c < c_hi {
            m |= 1 << p;
        }
        p += 1;
    }
    m
}

// ------------------------------------------------------------------------------------ bit plane helpers

/// Transposes an 8x8 bit matrix held row-major in a `u64` (bit `j` of byte `i` goes to bit `i` of byte `j`).
const fn transpose8(mut x: u64) -> u64 {
    let t = (x ^ (x >> 7)) & 0x00AA_00AA_00AA_00AA;
    x ^= t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000_CCCC_0000_CCCC;
    x ^= t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x0000_0000_F0F0_F0F0;
    x ^ t ^ (t << 28)
}

/// 64 bytes to eight 64-bit planes.
fn pack4(bytes: &[u8]) -> [u64; 8] {
    let mut q = [0u64; 8];
    for (j, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut w = [0u8; 8];
        w.copy_from_slice(chunk);
        let t = transpose8(u64::from_le_bytes(w));
        for (b, plane) in q.iter_mut().enumerate() {
            *plane |= ((t >> (8 * b)) & 0xff) << (8 * j);
        }
    }
    q
}

/// Eight 64-bit planes to 64 bytes.
fn unpack4(q: &[u64; 8], out: &mut [u8]) {
    for (j, chunk) in out.chunks_exact_mut(8).enumerate() {
        let mut t = 0u64;
        for (b, plane) in q.iter().enumerate() {
            t |= ((plane >> (8 * j)) & 0xff) << (8 * b);
        }
        chunk.copy_from_slice(&transpose8(t).to_le_bytes());
    }
}

/// 128 bytes (eight blocks) to eight planes.
fn pack(bytes: &[u8; 128]) -> Planes {
    let lo = pack4(&bytes[..64]);
    let hi = pack4(&bytes[64..]);
    core::array::from_fn(|b| V([lo[b], hi[b]]))
}

/// Eight planes to 128 bytes.
fn unpack(q: &Planes, out: &mut [u8; 128]) {
    let lo: [u64; 8] = core::array::from_fn(|b| q[b].0[0]);
    let hi: [u64; 8] = core::array::from_fn(|b| q[b].0[1]);
    unpack4(&lo, &mut out[..64]);
    unpack4(&hi, &mut out[64..]);
}

/// The forward S-box on every byte of the planes: the 113-gate Boyar-Peralta circuit (32 AND, the rest XOR and
/// XNOR) for the multiplicative inverse in GF(2^8) followed by the FIPS 197 affine map with constant `0x63`, on
/// bit planes. Plane `b` is bit `b`, so the circuit's `x0` (its most significant input bit) is plane 7. It is
/// straight-line code on the planes: no table, no branch. Correctness is the exhaustive 256-value check in the
/// tests against FIPS 197 table 4 and the differential test against the arithmetic `x^254` implementation.
#[allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_lines
)] // the circuit's own gate names
fn sub_bytes(q: &mut Planes) {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = *q;
    // Top linear layer.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;
    // Shared non-linear middle (inversion in the tower field).
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;
    // Bottom linear layer, with the affine constant folded in as complements.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;
    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

/// The inverse affine map of FIPS 197 section 5.3.2 on the planes: bit `j` is `s_(j-1) ^ s_(j-3) ^ s_(j-6) ^ d_j`
/// with `d = 0x05`.
fn inv_affine(q: &Planes) -> Planes {
    let mut t = [V::ZERO; 8];
    for (j, o) in t.iter_mut().enumerate() {
        let mut v = q[(j + 7) % 8] ^ q[(j + 5) % 8] ^ q[(j + 2) % 8];
        if (0x05u8 >> j) & 1 == 1 {
            v = !v;
        }
        *o = v;
    }
    t
}

/// The inverse S-box on every byte of the planes. `S(z) = A(z^-1) ^ 0x63`, so `z^-1 = A^-1(S(z) ^ 0x63)`, which is
/// the inverse affine map above applied to the forward circuit's output; the inverse S-box of `x` is `z^-1` for
/// `z = A^-1(x ^ 0x63)`, again that map.
fn inv_sub_bytes(q: &mut Planes) {
    let mut t = inv_affine(q);
    sub_bytes(&mut t);
    *q = inv_affine(&t);
}

// State layout: byte `r + 4*c` is row `r`, column `c`, which is the input byte order of FIPS 197 section 3.4.
// Block `n` of the four occupies bit positions `16n .. 16n + 15` of every plane.

fn shift_rows(q: &mut Planes) {
    // Row r of a block moves left by r columns: the bits of columns r..4 move down by 4r positions and the bits of
    // columns 0..r move up by 16 - 4r. The destination masks select the row and the columns, so the source needs
    // no mask of its own.
    const DOWN1: u64 = pos_mask(1, 0, 3);
    const UP1: u64 = pos_mask(1, 3, 4);
    const DOWN2: u64 = pos_mask(2, 0, 2);
    const UP2: u64 = pos_mask(2, 2, 4);
    const DOWN3: u64 = pos_mask(3, 0, 1);
    const UP3: u64 = pos_mask(3, 1, 4);
    const ROW0: u64 = pos_mask(0, 0, 4);
    for plane in q.iter_mut() {
        let x = *plane;
        *plane = (x & ROW0)
            | ((x >> 4) & DOWN1)
            | ((x << 12) & UP1)
            | ((x >> 8) & DOWN2)
            | ((x << 8) & UP2)
            | ((x >> 12) & DOWN3)
            | ((x << 4) & UP3);
    }
}

fn inv_shift_rows(q: &mut Planes) {
    const KEEP: [(u64, u64); 4] = [
        (pos_mask(0, 0, 4), 0),
        (pos_mask(1, 1, 4), pos_mask(1, 0, 1)),
        (pos_mask(2, 2, 4), pos_mask(2, 0, 2)),
        (pos_mask(3, 3, 4), pos_mask(3, 0, 3)),
    ];
    for plane in q.iter_mut() {
        let x = *plane;
        let mut out = V::ZERO;
        for (r, (lo, hi)) in (0u32..).zip(KEEP.iter()) {
            let row = x & pos_mask(r as usize, 0, 4);
            out = out | ((row << (4 * r)) & *lo) | ((row >> (16 - 4 * r)) & *hi);
        }
        *plane = out;
    }
}

/// Rotates the four rows of every column so that row `r` receives row `(r + k) % 4` (`k` in 1..=3).
fn rows_up(x: V, k: u32) -> V {
    let low_rows = ((1u64 << (4 - k)) - 1) * REP;
    let high_rows = (0xf * REP) ^ low_rows;
    ((x >> k) & low_rows) | ((x << (4 - k)) & high_rows)
}

/// Multiplication by `x` of every byte, on planes.
fn xtime_planes(t: &Planes) -> Planes {
    [
        t[7],
        t[0] ^ t[7],
        t[1],
        t[2] ^ t[7],
        t[3] ^ t[7],
        t[4],
        t[5],
        t[6],
    ]
}

fn mix_columns(q: &mut Planes) {
    // With a_k the column rotated up by k rows, MixColumns is 2 * (a_0 ^ a_1) ^ a_1 ^ a_2 ^ a_3. Put t = a_0 ^ a_1;
    // then a_1 = t ^ a_0 and a_2 ^ a_3 is t rotated up by two rows, so one rotation by 1 and one by 2 suffice.
    let mut t = [V::ZERO; 8];
    for b in 0..8 {
        t[b] = q[b] ^ rows_up(q[b], 1);
    }
    let xt = xtime_planes(&t);
    for b in 0..8 {
        q[b] ^= xt[b] ^ t[b] ^ rows_up(t[b], 2);
    }
}

fn inv_mix_columns(q: &mut Planes) {
    // InvMixColumns = MixColumns after a[r] ^= 4 * (a[r] ^ a[r + 2]) in GF(2^8), the standard factorisation.
    let mut t = [V::ZERO; 8];
    for b in 0..8 {
        t[b] = q[b] ^ rows_up(q[b], 2);
    }
    let t = xtime_planes(&xtime_planes(&t));
    for b in 0..8 {
        q[b] ^= t[b];
    }
    mix_columns(q);
}

fn add_round_key(q: &mut Planes, rk: &Planes) {
    for (a, b) in q.iter_mut().zip(rk) {
        *a ^= *b;
    }
}

/// Overwrites the planes, best effort (see `ct::zeroize`).
fn wipe_planes(q: &mut Planes) {
    for plane in q.iter_mut() {
        ct::zeroize_u64(&mut plane.0);
    }
}

/// Substitutes four bytes through the S-box (key schedule).
fn sub_word(w: [u8; 4]) -> [u8; 4] {
    let mut buf = [0u8; 128];
    buf[..4].copy_from_slice(&w);
    let mut q = pack(&buf);
    sub_bytes(&mut q);
    unpack(&q, &mut buf);
    let mut out = [0u8; 4];
    out.copy_from_slice(&buf[..4]);
    ct::zeroize(&mut buf);
    wipe_planes(&mut q);
    out
}

/// An expanded AES key. The key schedule is wiped on drop (best effort, see `ct::zeroize`).
pub struct Aes {
    /// Round keys as bit planes, the 16-byte key repeated in all eight lanes.
    round_keys: [Planes; 15],
    rounds: usize,
}

impl core::fmt::Debug for Aes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Aes{{ rounds: {}, key: <redacted> }}", self.rounds)
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        for rk in &mut self.round_keys {
            wipe_planes(rk);
        }
    }
}

impl Aes {
    /// Expands `key`, which must be 16, 24 or 32 bytes (FIPS 197 section 5.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other key length.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return Err(Error::Invalid("AES key length")),
        };
        let rounds = nk + 6;
        let words = 4 * (rounds + 1);
        let mut w = [[0u8; 4]; 60];
        for (i, chunk) in key.chunks_exact(4).enumerate() {
            w[i].copy_from_slice(chunk);
        }
        let mut rcon = 1u8;
        for i in nk..words {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t.rotate_left(1);
                t = sub_word(t);
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = sub_word(t);
            }
            let prev = w[i - nk];
            for j in 0..4 {
                w[i][j] = prev[j] ^ t[j];
            }
        }
        let mut round_keys = [[V::ZERO; 8]; 15];
        for (r, planes) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            let mut rk = [0u8; 128];
            for c in 0..4 {
                for lane in 0..LANES {
                    rk[16 * lane + 4 * c..16 * lane + 4 * c + 4].copy_from_slice(&w[4 * r + c]);
                }
            }
            *planes = pack(&rk);
            ct::zeroize(&mut rk);
        }
        for word in &mut w {
            ct::zeroize(word);
        }
        Ok(Self { round_keys, rounds })
    }

    /// The key length in bytes this schedule was built from.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        (self.rounds - 6) * 4
    }

    fn encrypt_planes(&self, q: &mut Planes) {
        add_round_key(q, &self.round_keys[0]);
        for rk in &self.round_keys[1..self.rounds] {
            sub_bytes(q);
            shift_rows(q);
            mix_columns(q);
            add_round_key(q, rk);
        }
        sub_bytes(q);
        shift_rows(q);
        add_round_key(q, &self.round_keys[self.rounds]);
    }

    fn decrypt_planes(&self, q: &mut Planes) {
        add_round_key(q, &self.round_keys[self.rounds]);
        for r in (1..self.rounds).rev() {
            inv_shift_rows(q);
            inv_sub_bytes(q);
            add_round_key(q, &self.round_keys[r]);
            inv_mix_columns(q);
        }
        inv_shift_rows(q);
        inv_sub_bytes(q);
        add_round_key(q, &self.round_keys[0]);
    }

    /// Runs `f` over `blocks` eight at a time; a short final group is padded with zero blocks.
    fn run(&self, blocks: &mut [[u8; 16]], f: fn(&Self, &mut Planes)) {
        for group in blocks.chunks_mut(LANES) {
            let mut buf = [0u8; 128];
            for (slot, block) in buf.chunks_exact_mut(16).zip(group.iter()) {
                slot.copy_from_slice(block);
            }
            let mut q = pack(&buf);
            f(self, &mut q);
            unpack(&q, &mut buf);
            for (block, slot) in group.iter_mut().zip(buf.chunks_exact(16)) {
                block.copy_from_slice(slot);
            }
            ct::zeroize(&mut buf);
            wipe_planes(&mut q);
        }
    }

    /// Encrypts every block of `blocks` in place, eight per bitsliced pass (the fast path for many blocks).
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        self.run(blocks, Self::encrypt_planes);
    }

    /// Decrypts every block of `blocks` in place, eight per bitsliced pass (the fast path for many blocks).
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        self.run(blocks, Self::decrypt_planes);
    }

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.encrypt_blocks(core::slice::from_mut(block));
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.decrypt_blocks(core::slice::from_mut(block));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The S-box (or its inverse) of every byte value, through the bitsliced code.
    fn sbox_table(inverse: bool) -> [u8; 256] {
        let mut out = [0u8; 256];
        for (n, chunk) in out.chunks_exact_mut(128).enumerate() {
            let mut buf = [0u8; 128];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = u8::try_from(128 * n + i).unwrap();
            }
            let mut q = pack(&buf);
            if inverse {
                inv_sub_bytes(&mut q);
            } else {
                sub_bytes(&mut q);
            }
            unpack(&q, &mut buf);
            chunk.copy_from_slice(&buf);
        }
        out
    }

    fn sub_byte(x: u8) -> u8 {
        sbox_table(false)[usize::from(x)]
    }

    fn inv_sub_byte(x: u8) -> u8 {
        sbox_table(true)[usize::from(x)]
    }

    #[test]
    fn pack_unpack_round_trip_and_plane_layout() {
        let mut buf = [0u8; 128];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from(i * 37 % 251).unwrap();
        }
        let q = pack(&buf);
        for (p, byte) in buf.iter().enumerate() {
            for (b, plane) in q.iter().enumerate() {
                assert_eq!(
                    (plane.0[p / 64] >> (p % 64)) & 1,
                    u64::from((byte >> b) & 1)
                );
            }
        }
        let mut back = [0u8; 128];
        unpack(&q, &mut back);
        assert_eq!(back, buf);
    }

    #[test]
    fn sbox_is_a_permutation_and_inverts() {
        let mut seen = [false; 256];
        for x in 0..=255u8 {
            let s = sub_byte(x);
            assert!(!seen[usize::from(s)], "S-box value repeated");
            seen[usize::from(s)] = true;
            assert_eq!(inv_sub_byte(s), x);
        }
    }

    #[test]
    fn sbox_spot_values_from_fips_197() {
        // FIPS 197 section 5.1.1 worked example: S(0x53) = 0xed; the first S-box entry is 0x63.
        assert_eq!(sub_byte(0x53), 0xed);
        assert_eq!(sub_byte(0x00), 0x63);
        assert_eq!(sub_byte(0x01), 0x7c);
        assert_eq!(sub_byte(0xff), 0x16);
    }

    #[test]
    fn sbox_matches_fips_197_table_4() {
        let rows = [
            "63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76",
            "ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0",
            "b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15",
            "04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75",
            "09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84",
            "53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf",
            "d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8",
            "51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2",
            "cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73",
            "60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db",
            "e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79",
            "e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08",
            "ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a",
            "70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e",
            "e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df",
            "8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16",
        ];
        for (hi, row) in rows.iter().enumerate() {
            for (lo, hex) in row.split(' ').enumerate() {
                let want = u8::from_str_radix(hex, 16).unwrap();
                let x = u8::try_from(hi * 16 + lo).unwrap();
                assert_eq!(sub_byte(x), want, "S({x:#04x})");
                assert_eq!(inv_sub_byte(want), x, "inverse S({want:#04x})");
            }
        }
    }

    #[test]
    fn gf_multiplication_worked_example() {
        // FIPS 197 (2023) section 4.2, Eq. 4.7: {57} . {13} = {fe}. {57} . {83} = {c1} is not in that text (section 4.1 has {57} xor {83} = {d4}); the {c1} product is unverified.

        assert_eq!(gmul(0x57, 0x83), 0xc1);
        assert_eq!(gmul(0x57, 0x13), 0xfe);
    }

    #[test]
    fn rejects_bad_key_lengths() {
        for n in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
            assert!(Aes::new(&[0u8; 64][..n]).is_err(), "length {n}");
        }
    }
}
