# gostack

How much stack the current thread has left, for ports of Go code that recurses (wave 11, P2R).

Go grows a goroutine's stack up to 1 GB, so recursive Go code (goccy/go-yaml's parser and
decoder, `text/template`) fails only there, with `runtime: goroutine stack exceeds
1000000000-byte limit` / `fatal error: stack overflow` and exit 2. A Rust thread has a fixed
stack: the ports ask `gostack::has_room(bytes)` before each level and report Go's stack
overflow (`godiag::crash::stack_overflow`, D7) where the stack is used up, instead of
overflowing.

- `low_bound()` / `remaining()`: the thread's real stack bounds from the OS
  (`pthread_getattr_np` on Linux and Android, `pthread_get_stackaddr_np` /
  `pthread_get_stacksize_np` on macOS, `GetCurrentThreadStackLimits` on Windows; other
  targets assume 1 MiB below the first query), cached per thread.
- `has_room(bytes)`: `bytes` plus a 256 KiB margin fit.
- `run_on_large_stack(f)`: run `f` on a `main` thread with the largest stack of `LARGE_STACKS`
  the OS grants (16, 8, 4, 2, 1 GiB, 256, 64 MiB: a Rust frame of these ports takes up to
  about ten times the stack of its Go frame, so recursion Go completes in 1 GB fits; the OS
  commits only what is used), else the caller's thread. The front door (`app/src/main.rs`)
  does the same with `std::thread` directly.

OS bindings only (`libc`, `windows-sys`); no C code. Tests: `cargo test`.
