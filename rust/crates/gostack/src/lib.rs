//! The current thread's stack, for ports of Go code that recurses.
//!
//! Go starts every goroutine with a small stack and grows it on demand up to 1 GB
//! (`runtime/debug.SetMaxStack`'s default on 64-bit platforms); recursion only fails there,
//! with `runtime: goroutine stack exceeds 1000000000-byte limit` / `fatal error: stack
//! overflow` and exit code 2. A Rust thread has a fixed stack, so a port that recurses as Go
//! does asks [`has_room`] before each level and, when the thread's stack is used up, reports
//! Go's stack overflow instead of overflowing (D7: Go's first line and exit code, never a
//! fallback).
//!
//! The tbls front door runs every command on a thread with a stack of up to 16 GiB
//! ([`LARGE_STACKS`], [`run_on_large_stack`]), enough for the recursion Go's main goroutine
//! completes in its 1 GB; the memory is reserved lazily by the OS. The bounds of any thread (the main thread, test threads, threads
//! the caller started) are read from the OS, so the check needs no set-up.

use std::cell::Cell;

/// Go's maximum goroutine stack on 64-bit platforms (`maxstacksize`, 1 GB).
pub const GO_MAX_STACK: usize = 1_000_000_000;

/// The stack of the front door's command thread, largest first: Go's goroutines may grow
/// to [`GO_MAX_STACK`], and a Rust frame of these ports takes up to about ten times the
/// stack of the Go frame it stands for (debug build; about four times optimized: Go parses
/// and executes 200,000 nested `{{if}}`/`{{with}}` blocks in its 1 GB, the Rust port needs
/// about 4 GiB). So the thread reserves up to 16 GiB (the OS commits only what is used),
/// and recursion Go completes completes here. Where the OS refuses a reservation (memory
/// limits, strict overcommit) the next size is tried.
#[cfg(target_pointer_width = "64")]
pub const LARGE_STACKS: &[usize] = &[
    16 << 30,
    8 << 30,
    4 << 30,
    2 << 30,
    1 << 30,
    256 << 20,
    64 << 20,
];
/// See the 64-bit definition (32-bit address spaces cannot reserve more).
#[cfg(not(target_pointer_width = "64"))]
pub const LARGE_STACKS: &[usize] = &[256 << 20, 64 << 20];

/// Stack kept free below the deepest checked frame: what the code between two checks and
/// the leaf work after the last one (formatting, allocation, the OS guard page) may use.
pub const MARGIN: usize = 256 << 10;

/// Assumed stack below the first query when the OS cannot say (other targets): a Rust
/// test thread has 2 MiB.
const UNKNOWN_STACK: usize = 1 << 20;

thread_local! {
    /// The lowest address this thread's stack may reach, once known.
    static LOW: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The address of a local of this frame: how deep the stack is (it grows down on every
/// supported target).
#[inline(never)]
pub fn position() -> usize {
    let marker = 0u8;
    std::hint::black_box(std::ptr::addr_of!(marker)) as usize
}

/// The lowest address of this thread's stack (the OS's bounds; a fixed assumption below the
/// first query on targets that cannot say).
pub fn low_bound() -> usize {
    if let Some(low) = LOW.with(Cell::get) {
        return low;
    }
    let low = os::low_bound().unwrap_or_else(|| position().saturating_sub(UNKNOWN_STACK));
    LOW.with(|l| l.set(Some(low)));
    low
}

/// Bytes of stack left below the caller's frame.
pub fn remaining() -> usize {
    position().saturating_sub(low_bound())
}

/// Whether `bytes` more (plus [`MARGIN`]) fit on this thread's stack.
pub fn has_room(bytes: usize) -> bool {
    remaining() > bytes.saturating_add(MARGIN)
}

/// Run `f` on a new thread (named `main`, as the thread it stands for) with the largest
/// stack of [`LARGE_STACKS`] the OS grants and return its result; a panic in `f` is resumed
/// on the caller. When no thread can be started at all, `f` runs on the caller's thread (deep recursion then reports Go's stack overflow
/// earlier; it never overflows).
pub fn run_on_large_stack<T, F>(f: F) -> T
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    use std::sync::{Arc, Mutex};
    let slot = Arc::new(Mutex::new(Some(f)));
    for &size in LARGE_STACKS {
        let mine = Arc::clone(&slot);
        let started = std::thread::Builder::new()
            .name("main".into())
            .stack_size(size)
            .spawn(move || {
                let g = mine.lock().ok().and_then(|mut s| s.take());
                g.map(|g| g())
            });
        if let Ok(handle) = started {
            match handle.join() {
                Ok(Some(v)) => return v,
                Ok(None) => break,
                Err(p) => std::panic::resume_unwind(p),
            }
        }
    }
    // No thread could be started: run on the caller's stack.
    let g = slot.lock().ok().and_then(|mut s| s.take());
    match g {
        Some(g) => g(),
        None => unreachable_value(),
    }
}

/// The closure was taken by a thread that returned nothing: impossible (a thread that takes
/// it runs it and returns its value, or panics and is resumed above).
#[allow(clippy::panic)]
fn unreachable_value<T>() -> T {
    panic!("gostack: the command thread produced no result")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod os {
    /// `pthread_getattr_np` + `pthread_attr_getstack` (glibc and musl: the main thread's
    /// bounds come from `RLIMIT_STACK` and `/proc/self/maps`).
    pub(super) fn low_bound() -> Option<usize> {
        // SAFETY: the attribute object is initialized by pthread_getattr_np before it is read
        // and destroyed exactly once; the out-pointers point to live locals.
        unsafe {
            let mut attr: libc::pthread_attr_t = std::mem::zeroed();
            if libc::pthread_getattr_np(libc::pthread_self(), &mut attr) != 0 {
                return None;
            }
            let mut addr: *mut libc::c_void = std::ptr::null_mut();
            let mut size: libc::size_t = 0;
            let r = libc::pthread_attr_getstack(&attr, &mut addr, &mut size);
            libc::pthread_attr_destroy(&mut attr);
            if r != 0 || addr.is_null() {
                return None;
            }
            Some(addr as usize)
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(unsafe_code)]
mod os {
    /// `pthread_get_stackaddr_np` (the top) less `pthread_get_stacksize_np`.
    pub(super) fn low_bound() -> Option<usize> {
        // SAFETY: both functions only read the calling thread's descriptor.
        unsafe {
            let me = libc::pthread_self();
            let top = libc::pthread_get_stackaddr_np(me) as usize;
            let size = libc::pthread_get_stacksize_np(me);
            if top == 0 || size == 0 {
                return None;
            }
            Some(top.saturating_sub(size))
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod os {
    /// `GetCurrentThreadStackLimits` (the reserved region, guard pages included).
    pub(super) fn low_bound() -> Option<usize> {
        let mut low: usize = 0;
        let mut high: usize = 0;
        // SAFETY: the out-pointers point to live locals.
        unsafe {
            windows_sys::Win32::System::Threading::GetCurrentThreadStackLimits(&mut low, &mut high);
        }
        if low == 0 || high <= low {
            return None;
        }
        // The thread's stack guarantee and guard pages sit at the low end.
        Some(low.saturating_add(64 << 10))
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
mod os {
    pub(super) fn low_bound() -> Option<usize> {
        None
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_test_thread_knows_its_stack() {
        let r = remaining();
        // Rust test threads have 2 MiB unless RUST_MIN_STACK says otherwise.
        assert!(r > 0 && r < 64 << 30, "{r}");
    }

    #[test]
    fn the_large_thread_has_at_least_a_gib() {
        let r = run_on_large_stack(remaining);
        assert!(r > (1 << 30) - (4 << 20), "{r}");
        assert!(run_on_large_stack(|| has_room(900 << 20)));
    }

    #[test]
    fn recursion_stops_at_the_end_of_the_stack() {
        // `cap` stops the descent once the claim is proven: touching all of a 16 GiB stack
        // gets the test killed for lack of memory on a loaded machine.
        fn down(n: usize, cap: usize) -> usize {
            if n >= cap || !has_room(0) {
                return n;
            }
            let pad = std::hint::black_box([0u8; 1024]);
            down(n + 1, cap) + usize::from(pad[0])
        }
        let small = std::thread::Builder::new()
            .stack_size(4 << 20)
            .spawn(|| down(0, usize::MAX))
            .map(|h| h.join().unwrap_or(0))
            .unwrap_or(0);
        assert!(small > 1000, "{small}");
        let cap = 100 * small + 1;
        let big = run_on_large_stack(move || down(0, cap));
        assert!(big == cap, "{big} vs {small}");
    }

    #[test]
    fn panics_are_resumed() {
        let r = std::panic::catch_unwind(|| run_on_large_stack(|| -> u8 { panic!("boom") }));
        assert!(r.is_err());
    }
}
