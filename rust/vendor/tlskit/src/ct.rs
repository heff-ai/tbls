//! Constant-time helpers and best-effort zeroisation.
//!
//! # What Rust guarantees
//!
//! Nothing. The language has no constant-time semantics: the optimiser may turn a branch-free
//! expression into a branch, split a loop into an early exit, or elide a store it can prove is dead.
//! These helpers are written so that the straightforward lowering has no secret-dependent branch or
//! index, and they pass their results through [`core::hint::black_box`], which is documented as a
//! best-effort barrier and not a guarantee. They have not been checked against any particular
//! compiler output. Lengths are treated as public: a length mismatch returns early.
//!
//! Zeroisation is likewise best effort. `unsafe` (and with it volatile writes) is forbidden in this
//! crate, so a compiler that can prove a buffer is never read again could remove the overwrite; the
//! [`core::hint::black_box`] on the cleared slice and a compiler fence make that unlikely but do not
//! forbid it. Copies the compiler made in registers or on the stack earlier are not reached at all.

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

/// Compare two byte strings for equality without a data-dependent branch or early exit.
///
/// The running time depends on the lengths and not on where the contents differ. Strings of unequal
/// length compare unequal immediately.
#[must_use]
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    is_zero_u8(black_box(acc))
}

/// Return true when `x` is zero, computed without a branch.
#[must_use]
pub fn is_zero_u8(x: u8) -> bool {
    // (x - 1) borrows into bit 8 only when x is zero.
    let wide = u16::from(x);
    black_box(((wide.wrapping_sub(1) >> 8) & 1) == 1)
}

/// An all-ones mask when `cond` is true and zero otherwise.
#[must_use]
pub fn mask_u64(cond: bool) -> u64 {
    black_box(0u64.wrapping_sub(u64::from(cond)))
}

/// Return `a` when `cond` is true and `b` otherwise, without branching on `cond`.
#[must_use]
pub fn select_u64(cond: bool, a: u64, b: u64) -> u64 {
    let m = mask_u64(cond);
    (a & m) | (b & !m)
}

/// Return `a` when `cond` is true and `b` otherwise, without branching on `cond`.
#[must_use]
pub fn select_u32(cond: bool, a: u32, b: u32) -> u32 {
    let m = u32::try_from(mask_u64(cond) & u64::from(u32::MAX)).unwrap_or(0);
    (a & m) | (b & !m)
}

/// Write `a` into `out` when `cond` is true and `b` otherwise, without branching on `cond`.
///
/// # Panics
///
/// Panics if the three slices are not all the same length (lengths are public).
pub fn select_bytes(cond: bool, a: &[u8], b: &[u8], out: &mut [u8]) {
    assert!(
        a.len() == b.len() && a.len() == out.len(),
        "select_bytes: length mismatch"
    );
    let m = u8::try_from(mask_u64(cond) & 0xff).unwrap_or(0);
    for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
        *o = (x & m) | (y & !m);
    }
}

/// Overwrite `buf` with zeros, best effort (see the module documentation).
pub fn zeroize(buf: &mut [u8]) {
    buf.fill(0);
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite `buf` with zeros, best effort (see the module documentation).
pub fn zeroize_u32(buf: &mut [u32]) {
    buf.fill(0);
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite `buf` with zeros, best effort (see the module documentation).
pub fn zeroize_u64(buf: &mut [u64]) {
    buf.fill(0);
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

/// A buffer that holds secret material and is overwritten when it goes out of scope, on every exit path
/// including `?` returns and panics.
///
/// This is `fill(0)` plus [`core::hint::black_box`], like [`zeroize`]: safe Rust has no volatile store, so
/// the wipe is best effort. It reaches this value only, not copies the compiler made in registers or on the
/// stack, and not a `Vec`'s earlier allocation after growth (allocate at the final size instead).
pub(crate) struct Secret<T: Wipe>(T);

/// A value that can overwrite itself with zeros.
pub(crate) trait Wipe {
    /// Overwrites the value with zeros, best effort.
    fn wipe(&mut self);
    /// Whether every octet or limb is zero (used by the wipe-observing tests only).
    #[cfg(test)]
    fn is_zero(&self) -> bool;
}

impl<T: Wipe> Secret<T> {
    /// Takes ownership of `value`; it is wiped when the guard drops.
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T: Wipe> core::ops::Deref for Secret<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> core::ops::DerefMut for Secret<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Wipe> Drop for Secret<T> {
    fn drop(&mut self) {
        #[cfg(test)]
        let was_nonzero = !self.0.is_zero();
        self.0.wipe();
        #[cfg(test)]
        {
            assert!(self.0.is_zero(), "wipe left a non-zero value");
            observe::record(was_nonzero);
        }
    }
}

impl<const N: usize> Wipe for [u8; N] {
    fn wipe(&mut self) {
        zeroize(self);
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.iter().all(|&b| b == 0)
    }
}

impl<const N: usize> Wipe for [u64; N] {
    fn wipe(&mut self) {
        zeroize_u64(self);
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.iter().all(|&b| b == 0)
    }
}

impl Wipe for alloc::vec::Vec<u8> {
    fn wipe(&mut self) {
        zeroize(self);
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.iter().all(|&b| b == 0)
    }
}

impl Wipe for alloc::vec::Vec<u64> {
    fn wipe(&mut self) {
        zeroize_u64(self);
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.iter().all(|&b| b == 0)
    }
}

/// Counts, per thread, how many [`Secret`] guards were dropped and how many of those held a non-zero value
/// when they dropped (an all-zero guard proves nothing about the wipe). Unit tests read the deltas.
#[cfg(test)]
pub(crate) mod observe {
    extern crate std;
    use core::cell::Cell;

    std::thread_local! {
        static DROPS: Cell<usize> = const { Cell::new(0) };
        static NONZERO: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn record(was_nonzero: bool) {
        DROPS.with(|c| c.set(c.get() + 1));
        if was_nonzero {
            NONZERO.with(|c| c.set(c.get() + 1));
        }
    }

    /// Guards dropped on this thread so far.
    pub(crate) fn drops() -> usize {
        DROPS.with(Cell::get)
    }

    /// Guards that held a non-zero value when dropped, on this thread so far.
    pub(crate) fn nonzero_drops() -> usize {
        NONZERO.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_detects_difference_at_every_position() {
        let a = [7u8; 33];
        assert!(eq(&a, &a));
        for i in 0..a.len() {
            let mut b = a;
            b[i] ^= 0x80;
            assert!(!eq(&a, &b), "difference at {i} missed");
        }
        assert!(!eq(&a, &a[..32]));
        assert!(eq(&[], &[]));
    }

    #[test]
    fn is_zero_covers_all_bytes() {
        for x in 0..=255u8 {
            assert_eq!(is_zero_u8(x), x == 0);
        }
    }

    #[test]
    fn select_picks_the_right_arm() {
        assert_eq!(select_u64(true, 1, 2), 1);
        assert_eq!(select_u64(false, 1, 2), 2);
        assert_eq!(select_u32(true, 0xdead_beef, 5), 0xdead_beef);
        assert_eq!(select_u32(false, 0xdead_beef, 5), 5);
        let mut out = [0u8; 3];
        select_bytes(true, &[1, 2, 3], &[4, 5, 6], &mut out);
        assert_eq!(out, [1, 2, 3]);
        select_bytes(false, &[1, 2, 3], &[4, 5, 6], &mut out);
        assert_eq!(out, [4, 5, 6]);
    }

    #[test]
    fn a_secret_guard_wipes_on_drop_and_on_early_return() {
        fn early(fail: bool) -> Result<u8, ()> {
            let g = Secret::new([0xa5u8; 16]);
            if fail {
                return Err(());
            }
            Ok(g[0])
        }
        let (d0, n0) = (observe::drops(), observe::nonzero_drops());
        let g = Secret::new(alloc::vec![7u64; 3]);
        assert_eq!(g.len(), 3, "derefs to the value");
        drop(g);
        assert_eq!(early(true), Err(()));
        assert_eq!(early(false), Ok(0xa5));
        assert_eq!(observe::drops() - d0, 3);
        assert_eq!(observe::nonzero_drops() - n0, 3);
        // An all-zero guard is counted as a drop but not as a wipe of anything.
        drop(Secret::new([0u8; 4]));
        assert_eq!(observe::drops() - d0, 4);
        assert_eq!(observe::nonzero_drops() - n0, 3);
    }

    #[test]
    fn zeroize_clears() {
        let mut a = [9u8; 5];
        zeroize(&mut a);
        assert_eq!(a, [0; 5]);
        let mut b = [9u32; 5];
        zeroize_u32(&mut b);
        assert_eq!(b, [0; 5]);
        let mut c = [9u64; 5];
        zeroize_u64(&mut c);
        assert_eq!(c, [0; 5]);
    }
}
