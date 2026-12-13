//! Windows byte-range locks and mapped-view copies, the calls SQLite's win32 VFS makes on a
//! database and its `-shm` file (`os_win.c` of SQLite 3.54.1, the copy go-sqlite3 v1.14.53
//! compiles on windows): `winLockFile` / `winUnlockFile` (`LockFileEx` / `UnlockFileEx` with
//! an `OVERLAPPED` carrying the 64-bit offset) and the `-shm` access through a file mapping
//! (`winShmMap`: `CreateFileMappingW` + `MapViewOfFile`).
//!
//! The mapping matters because windows byte-range locks are mandatory for `ReadFile` /
//! `WriteFile`: a shared lock denies every process write access to its bytes, an exclusive one
//! denies other handles read access too. SQLite never meets that on the `-shm` because it
//! only touches the file through a mapped view (locks do not apply to views); the lock bytes
//! (120..136) share the `WalCkptInfo` area with `nBackfillAttempted` (128..132), so a writer
//! that keeps the index current must store there through a view as well.
//!
//! The `unsafe` FFI is confined to this file (and `winapi.rs`, `registry.rs`); everything
//! exported is safe. Off windows the module is empty.

#[cfg(windows)]
pub use imp::*;

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_LOCK_VIOLATION, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS,
        MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    fn split(v: u64) -> (u32, u32) {
        ((v & 0xffff_ffff) as u32, (v >> 32) as u32)
    }

    fn overlapped_at(offset: u64) -> OVERLAPPED {
        let (lo, hi) = split(offset);
        let mut o = OVERLAPPED::default();
        o.Anonymous.Anonymous.Offset = lo;
        o.Anonymous.Anonymous.OffsetHigh = hi;
        o
    }

    fn handle(file: &File) -> HANDLE {
        file.as_raw_handle() as HANDLE
    }

    /// `LockFileEx(file, flags, 0, len, &OVERLAPPED{offset})`: `exclusive` adds
    /// `LOCKFILE_EXCLUSIVE_LOCK`, `fail_immediately` adds `LOCKFILE_FAIL_IMMEDIATELY` (without
    /// it the call waits on a handle opened for synchronous I/O, as every `std::fs::File` is).
    ///
    /// `Ok(true)`: locked. `Ok(false)`: another lock conflicts (`ERROR_LOCK_VIOLATION`, or
    /// `ERROR_IO_PENDING` should the handle be asynchronous). `Err`: any other failure, with
    /// the Win32 code as the raw OS error (`ERROR_INVALID_HANDLE`, ...).
    pub fn lock_file_ex(
        file: &File,
        offset: u64,
        len: u64,
        exclusive: bool,
        fail_immediately: bool,
    ) -> io::Result<bool> {
        let mut flags = 0;
        if exclusive {
            flags |= LOCKFILE_EXCLUSIVE_LOCK;
        }
        if fail_immediately {
            flags |= LOCKFILE_FAIL_IMMEDIATELY;
        }
        let (lo, hi) = split(len);
        let mut o = overlapped_at(offset);
        // SAFETY: the handle is a live file handle borrowed from `file` for the duration of the
        // call; `o` is a valid, initialized OVERLAPPED that outlives the call (a synchronous
        // handle completes the call before it returns).
        #[allow(unsafe_code)]
        let ok = unsafe { LockFileEx(handle(file), flags, 0, lo, hi, &mut o) };
        if ok != 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(c) if c == ERROR_LOCK_VIOLATION as i32 || c == ERROR_IO_PENDING as i32 => {
                Ok(false)
            }
            _ => Err(e),
        }
    }

    /// `UnlockFileEx(file, 0, len, &OVERLAPPED{offset})`. The range must be exactly one that
    /// was locked through this handle; otherwise windows answers `ERROR_NOT_LOCKED` (returned
    /// as the error, callers that unlock speculatively ignore it as SQLite does).
    pub fn unlock_file_ex(file: &File, offset: u64, len: u64) -> io::Result<()> {
        let (lo, hi) = split(len);
        let mut o = overlapped_at(offset);
        // SAFETY: as in `lock_file_ex`.
        #[allow(unsafe_code)]
        let ok = unsafe { UnlockFileEx(handle(file), 0, lo, hi, &mut o) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn granularity() -> u64 {
        let mut si = SYSTEM_INFO::default();
        // SAFETY: `si` is a valid, writable SYSTEM_INFO.
        #[allow(unsafe_code)]
        unsafe {
            GetSystemInfo(&mut si)
        };
        u64::from(si.dwAllocationGranularity).max(1)
    }

    /// A read/write view of `[offset, offset + len)` of a file, unmapped on drop.
    struct View {
        map: HANDLE,
        base: MEMORY_MAPPED_VIEW_ADDRESS,
        /// Where the requested offset starts inside the view.
        shift: usize,
        len: usize,
    }

    impl View {
        /// `winShmMap`: `CreateFileMappingW(PAGE_READWRITE, size = offset + len)` (a file
        /// shorter than that grows, as SQLite's mapping of a new region makes it) and
        /// `MapViewOfFile(FILE_MAP_READ | FILE_MAP_WRITE)` from the allocation-granularity
        /// boundary below `offset`.
        fn new(file: &File, offset: u64, len: usize) -> io::Result<View> {
            let too_big = || io::Error::from(io::ErrorKind::InvalidInput);
            let end = offset
                .checked_add(u64::try_from(len).map_err(|_| too_big())?)
                .ok_or_else(too_big)?;
            let (lo, hi) = split(end);
            // SAFETY: a live file handle borrowed from `file`; no security attributes and no
            // name (null pointers are allowed for both).
            #[allow(unsafe_code)]
            let map = unsafe {
                CreateFileMappingW(
                    handle(file),
                    std::ptr::null(),
                    PAGE_READWRITE,
                    hi,
                    lo,
                    std::ptr::null(),
                )
            };
            if map.is_null() {
                return Err(io::Error::last_os_error());
            }
            let g = granularity();
            let start = offset - offset % g;
            let shift = usize::try_from(offset - start).map_err(|_| too_big())?;
            let (slo, shi) = split(start);
            // SAFETY: `map` is the mapping handle created above; the view lies inside the
            // mapping's size (`end`).
            #[allow(unsafe_code)]
            let base = unsafe {
                MapViewOfFile(map, FILE_MAP_READ | FILE_MAP_WRITE, shi, slo, shift + len)
            };
            if base.Value.is_null() {
                let e = io::Error::last_os_error();
                // SAFETY: `map` is a handle this function owns.
                #[allow(unsafe_code)]
                unsafe {
                    CloseHandle(map)
                };
                return Err(e);
            }
            Ok(View {
                map,
                base,
                shift,
                len,
            })
        }

        fn ptr(&self) -> *mut u8 {
            self.base.Value.cast::<u8>().wrapping_add(self.shift)
        }
    }

    impl Drop for View {
        fn drop(&mut self) {
            // SAFETY: `base` and `map` were returned by MapViewOfFile / CreateFileMappingW and
            // are released exactly once here.
            #[allow(unsafe_code)]
            unsafe {
                UnmapViewOfFile(self.base);
                CloseHandle(self.map);
            }
        }
    }

    /// Copy `buf.len()` bytes at `offset` out of a mapped view of `file` (reads bytes other
    /// handles hold exclusive byte-range locks on, as SQLite's `-shm` readers do).
    pub fn read_mapped(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let v = View::new(file, offset, buf.len())?;
        // SAFETY: the view maps at least `shift + len` bytes from `base`, so `ptr()` is valid
        // for `len == buf.len()` reads; `buf` is a distinct Rust allocation.
        #[allow(unsafe_code)]
        unsafe {
            std::ptr::copy_nonoverlapping(v.ptr().cast_const(), buf.as_mut_ptr(), v.len)
        };
        Ok(())
    }

    /// Copy `data` to `offset` of `file` through a mapped view (stores into bytes that are
    /// byte-range locked, as SQLite's `-shm` writers do; the file grows to `offset + len` if
    /// it is shorter).
    pub fn write_mapped(file: &File, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let v = View::new(file, offset, data.len())?;
        // SAFETY: the view is writable and maps at least `shift + len` bytes from `base`;
        // `data` is a distinct Rust allocation of `len` bytes.
        #[allow(unsafe_code)]
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), v.ptr(), v.len)
        };
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn scratch(name: &str) -> std::path::PathBuf {
            let mut p = std::env::temp_dir();
            p.push(format!("gosys-filelock-{}-{name}", std::process::id()));
            p
        }

        #[test]
        fn locks_conflict_between_handles() -> io::Result<()> {
            let p = scratch("lock");
            let a = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)?;
            let b = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&p)?;
            let pending = 0x4000_0000;
            assert!(lock_file_ex(&a, pending + 2, 510, false, true)?);
            assert!(lock_file_ex(&b, pending + 2, 510, false, true)?);
            assert!(lock_file_ex(&b, pending, 1, true, true)?);
            assert!(!lock_file_ex(&a, pending, 1, false, true)?);
            unlock_file_ex(&b, pending, 1)?;
            assert!(!lock_file_ex(&a, pending + 2, 510, true, true)?);
            unlock_file_ex(&b, pending + 2, 510)?;
            unlock_file_ex(&a, pending + 2, 510)?;
            assert!(lock_file_ex(&a, pending + 2, 510, true, true)?);
            assert!(!lock_file_ex(&b, pending + 2, 510, false, true)?);
            unlock_file_ex(&a, pending + 2, 510)?;
            assert!(unlock_file_ex(&a, pending + 2, 510).is_err());
            drop((a, b));
            std::fs::remove_file(&p)
        }

        #[test]
        fn mapped_copies_reach_locked_bytes() -> io::Result<()> {
            let p = scratch("map");
            let a = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)?;
            a.set_len(32768)?;
            let b = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&p)?;
            assert!(lock_file_ex(&b, 128, 1, false, true)?);
            write_mapped(&a, 128, &7u32.to_ne_bytes())?;
            let mut got = [0u8; 4];
            read_mapped(&a, 128, &mut got)?;
            assert_eq!(u32::from_ne_bytes(got), 7);
            unlock_file_ex(&b, 128, 1)?;
            drop((a, b));
            std::fs::remove_file(&p)
        }
    }
}
