//! The writes go-sqlite3 makes to the user's database when the DSN asks for them (ADR-029
//! point 3, approved): `_auto_vacuum=1|2` on an empty or auto-vacuum database, `_journal_mode`
//! into WAL (header bytes 18/19, page 1 of an empty file) and out of WAL (checkpoint, `-wal`
//! and `-shm` removed, header bytes 18/19, the journal file the new mode leaves). The pages
//! are computed by `sqlite_catalog::write` (SQLite's b-tree and pager rules, including the
//! full auto-vacuum at commit); this module takes SQLite's locks (the PENDING, RESERVED and
//! SHARED byte ranges; unix: `fcntl` as `unixLock`; windows: `LockFileEx` as `winLock`, see
//! `winproto`), waits like SQLite's busy handler, writes the rollback journal before the
//! database file and syncs both.
//!
//! What the file looks like afterwards is what go-sqlite3 leaves once its connections are
//! closed: a write in WAL mode is applied to the database file together with the committed
//! frames and the `-wal`/`-shm` files are removed, because that is the state SQLite's last
//! connection leaves (its close checkpoints and deletes them) — only when no other
//! connection is attached (SQLite's close needs the EXCLUSIVE lock for that too). With
//! another connection attached, the frames are appended to the `-wal` and the wal-index in
//! the `-shm` is updated, as SQLite's writer does (`wal_append`).
//!
//! Housekeeping SQLite does without being asked is still not done (approved deviation):
//! checkpointing a WAL on close when nothing was written, deleting a stale `-wal` next to an
//! empty database, dot-file lock directories.

use std::fs::File;
use std::path::{Path, PathBuf};

use schema_rs::{Error, Result};
use sqlite_catalog::write::{
    BTREE_INCR_VACUUM, BTREE_LARGEST_ROOT_PAGE, Commit, DEFAULT_PAGE_SIZE, Txn, journal_image,
};

use crate::open::{busy_wait, go_errno};

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

fn locked() -> Error {
    go("database is locked")
}

fn io_err(e: &std::io::Error) -> Error {
    go(format!(
        "disk I/O error: {}",
        go_errno(e.raw_os_error().unwrap_or(5))
    ))
}

/// The checksum initializer of the journals written here. SQLite draws it at random
/// (`sqlite3_randomness`); a fixed value keeps the files deterministic (class G). It only
/// shows in the record checksums of a `PERSIST` journal left behind.
const JOURNAL_NONCE: u32 = 0;

/// A rollback journal mode (`PRAGMA journal_mode` other than WAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalMode {
    Delete,
    Truncate,
    Persist,
    Memory,
    Off,
}

impl JournalMode {
    /// go-sqlite3's upper-cased `_journal_mode` value (WAL is not a rollback mode).
    pub(crate) fn from_go(s: &str) -> Option<JournalMode> {
        Some(match s {
            "DELETE" => JournalMode::Delete,
            "TRUNCATE" => JournalMode::Truncate,
            "PERSIST" => JournalMode::Persist,
            "MEMORY" => JournalMode::Memory,
            "OFF" => JournalMode::Off,
            _ => return None,
        })
    }

    fn has_file(self) -> bool {
        matches!(
            self,
            JournalMode::Delete | JournalMode::Truncate | JournalMode::Persist
        )
    }
}

/// What one statement writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    /// `PRAGMA auto_vacuum = 1|2` (`setMeta6`).
    AutoVacuum(i32),
    /// `sqlite3BtreeSetVersion` (1 rollback journal, 2 WAL).
    Version(u8),
}

fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_os_string();
    p.push(suffix);
    PathBuf::from(p)
}

#[cfg(unix)]
fn read_at(f: &File, off: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut done = 0;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        match f.read_at(rest, off + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(windows)]
fn read_at(f: &File, off: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    let mut done = 0;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        match f.seek_read(rest, off + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(unix)]
fn write_at(f: &File, off: u64, buf: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.write_all_at(buf, off)
}

#[cfg(windows)]
fn write_at(f: &File, off: u64, buf: &[u8]) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0;
    while done < buf.len() {
        let Some(rest) = buf.get(done..) else {
            break;
        };
        done += f.seek_write(rest, off + done as u64)?;
    }
    Ok(())
}

/// SQLite's lock bytes on the database file, the same for the unix and win32 VFSes
/// (`PENDING_BYTE` of `sqlite3PendingByte`, `RESERVED_BYTE`, `SHARED_FIRST`, `SHARED_SIZE`).
pub(crate) const PENDING_BYTE: u64 = 0x4000_0000;
pub(crate) const RESERVED_BYTE: u64 = PENDING_BYTE + 1;
pub(crate) const SHARED_FIRST: u64 = PENDING_BYTE + 2;
pub(crate) const SHARED_SIZE: u64 = 510;

/// SQLite's lock levels on the database file (`NO_LOCK` .. `EXCLUSIVE_LOCK`).
// `Pending` is only reached by `winproto` (windows; unit-tested on every platform).
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    No,
    Shared,
    Reserved,
    Pending,
    Exclusive,
}

/// The parts of `[off, off + len)` outside the lock-byte range `[PENDING_BYTE,
/// PENDING_BYTE + 512)`, as (file offset, offset inside the buffer, length). SQLite never
/// reads or writes those bytes (the pager skips the lock-byte page); on windows they are
/// mandatory-locked, so a whole-file copy (the hot-journal rollback) goes around them.
pub(crate) fn outside_lock_bytes(off: u64, len: usize) -> Vec<(u64, usize, usize)> {
    let (lo, hi) = (PENDING_BYTE, PENDING_BYTE + 2 + SHARED_SIZE);
    let end = off + len as u64;
    let mut out = Vec::new();
    if end <= lo || off >= hi {
        if len > 0 {
            out.push((off, 0, len));
        }
        return out;
    }
    if off < lo {
        out.push((off, 0, (lo - off) as usize));
    }
    if end > hi {
        let from = hi.max(off);
        out.push((from, (from - off) as usize, (end - from) as usize));
    }
    out
}

/// A byte-range lock primitive on one open file: windows' `LockFileEx`/`UnlockFileEx` (or a
/// model of them in the tests).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) trait Ranges {
    /// Try to lock `[start, start + len)` (`LOCKFILE_FAIL_IMMEDIATELY`); `Ok(false)` when
    /// another lock conflicts.
    fn lock(&self, start: u64, len: u64, exclusive: bool) -> Result<bool>;
    /// Remove the lock on exactly `[start, start + len)`; failures (`ERROR_NOT_LOCKED`) are
    /// ignored, as SQLite ignores them.
    fn unlock(&self, start: u64, len: u64);
}

/// The win32 VFS's database locks (`winLock`, `winUnlock`, `winGetReadLock`,
/// `winUnlockReadLock` of SQLite 3.54.1): the PENDING byte taken for a SHARED lock (shared,
/// then released) and from RESERVED to EXCLUSIVE (exclusive, three tries 1 ms apart), the
/// read lock as a shared lock on the whole SHARED range, released before the exclusive lock
/// on that range (windows locks of one handle do not upgrade) and taken back when that fails.
/// Used on windows; the unit tests run it on every platform against a model of windows locks.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) mod winproto {
    use super::{
        Level, PENDING_BYTE, RESERVED_BYTE, Ranges, Result, SHARED_FIRST, SHARED_SIZE, go,
    };

    /// `winLock(want)`; `Ok(false)` is SQLITE_BUSY (`cur` then says what is held).
    pub(crate) fn lock(
        r: &impl Ranges,
        cur: &mut Level,
        want: Level,
        sleep: &mut dyn FnMut(),
    ) -> Result<bool> {
        if *cur >= want {
            return Ok(true);
        }
        let mut res = true;
        let mut new = *cur;
        let mut got_pending = false;
        if want == Level::Shared || (want == Level::Exclusive && *cur == Level::Reserved) {
            let exclusive = want == Level::Exclusive;
            let mut cnt = 3;
            while cnt > 0 {
                res = r.lock(PENDING_BYTE, 1, exclusive)?;
                if res {
                    break;
                }
                cnt -= 1;
                if cnt > 0 {
                    sleep();
                }
            }
            got_pending = res;
        }
        if want == Level::Shared && res {
            res = r.lock(SHARED_FIRST, SHARED_SIZE, false)?;
            if res {
                new = Level::Shared;
            }
        }
        if want == Level::Reserved && res {
            res = r.lock(RESERVED_BYTE, 1, true)?;
            if res {
                new = Level::Reserved;
            }
        }
        if want == Level::Exclusive && res {
            new = Level::Pending;
            got_pending = false;
        }
        if want == Level::Exclusive && res {
            r.unlock(SHARED_FIRST, SHARED_SIZE);
            res = r.lock(SHARED_FIRST, SHARED_SIZE, true)?;
            if res {
                new = Level::Exclusive;
            } else {
                let _ = r.lock(SHARED_FIRST, SHARED_SIZE, false)?;
            }
        }
        if got_pending && want == Level::Shared {
            r.unlock(PENDING_BYTE, 1);
        }
        *cur = new;
        Ok(res)
    }

    /// `winUnlock(to)` (`to` is `No` or `Shared`).
    pub(crate) fn unlock(r: &impl Ranges, cur: &mut Level, to: Level) -> Result<()> {
        let t = *cur;
        let mut ok = true;
        if t >= Level::Exclusive {
            r.unlock(SHARED_FIRST, SHARED_SIZE);
            if to == Level::Shared && !r.lock(SHARED_FIRST, SHARED_SIZE, false)? {
                ok = false;
            }
        }
        if t >= Level::Reserved {
            r.unlock(RESERVED_BYTE, 1);
        }
        if to == Level::No && t >= Level::Shared {
            r.unlock(SHARED_FIRST, SHARED_SIZE);
        }
        if t >= Level::Pending {
            r.unlock(PENDING_BYTE, 1);
        }
        *cur = to;
        if ok {
            Ok(())
        } else {
            // SQLITE_IOERR_UNLOCK ("should never happen": the read lock is always free).
            Err(go("disk I/O error"))
        }
    }
}

/// SQLite's file locks on the database (`unixLock` / `unixUnlock`): `fcntl` locks change
/// type in place, so these need no state (`_level` is only kept in step).
#[cfg(unix)]
mod lock {
    use super::*;
    use nix::fcntl::{FcntlArg, fcntl};
    use nix::libc::{F_RDLCK, F_UNLCK, F_WRLCK, SEEK_SET, c_short};
    use std::cell::Cell;

    fn short<T: TryInto<c_short>>(v: T) -> Result<c_short> {
        v.try_into()
            .map_err(|_| go("sqlite: internal error: lock constant out of range"))
    }

    /// `F_SETLK`; false when another process holds a conflicting lock (SQLITE_BUSY).
    fn setlk<T: TryInto<c_short>>(f: &File, kind: T, start: u64, len: u64) -> Result<bool> {
        let fl = nix::libc::flock {
            l_type: short(kind)?,
            l_whence: short(SEEK_SET)?,
            l_start: start as i64,
            l_len: len as i64,
            l_pid: 0,
        };
        match fcntl(f, FcntlArg::F_SETLK(&fl)) {
            Ok(_) => Ok(true),
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EACCES) => Ok(false),
            Err(e) => Err(go(format!("disk I/O error: {}", go_errno(e as i32)))),
        }
    }

    /// SHARED: a read lock on PENDING while the shared range is read-locked.
    fn shared(f: &File) -> Result<bool> {
        if !setlk(f, F_RDLCK, PENDING_BYTE, 1)? {
            return Ok(false);
        }
        let ok = setlk(f, F_RDLCK, SHARED_FIRST, SHARED_SIZE)?;
        setlk(f, F_UNLCK, PENDING_BYTE, 1)?;
        Ok(ok)
    }

    /// PENDING, then EXCLUSIVE (the PENDING lock stays while the shared range is busy).
    fn exclusive(f: &File) -> Result<bool> {
        if !setlk(f, F_WRLCK, PENDING_BYTE, 1)? {
            return Ok(false);
        }
        setlk(f, F_WRLCK, SHARED_FIRST, SHARED_SIZE)
    }

    pub(super) fn take(f: &File, level: &Cell<Level>, want: Level) -> Result<bool> {
        let ok = match want {
            Level::No => true,
            Level::Shared => shared(f)?,
            Level::Reserved => setlk(f, F_WRLCK, RESERVED_BYTE, 1)?,
            Level::Pending | Level::Exclusive => exclusive(f)?,
        };
        if ok && want > level.get() {
            level.set(want);
        }
        Ok(ok)
    }

    pub(super) fn unlock(f: &File, level: &Cell<Level>) {
        let _ = setlk(f, F_UNLCK, PENDING_BYTE, 512);
        level.set(Level::No);
    }
}

/// Windows: the win32 VFS's byte-range locks (`winproto`) through `LockFileEx` /
/// `UnlockFileEx` (`gosys::filelock`), so other SQLite connections on windows see exactly
/// the locks a go-sqlite3 connection takes, and a write in WAL mode with another connection
/// attached appends to the `-wal` (`crate::walappend`) as Go does.
#[cfg(windows)]
mod lock {
    use super::*;
    use std::cell::Cell;

    /// `ERROR_INVALID_HANDLE`: the one failure `winLock` reports as SQLITE_IOERR_LOCK.
    const ERROR_INVALID_HANDLE: i32 = 6;

    struct Win<'a>(&'a File);

    impl Ranges for Win<'_> {
        fn lock(&self, start: u64, len: u64, exclusive: bool) -> Result<bool> {
            match gosys::filelock::lock_file_ex(self.0, start, len, exclusive, true) {
                Ok(b) => Ok(b),
                Err(e) if e.raw_os_error() == Some(ERROR_INVALID_HANDLE) => Err(io_err(&e)),
                // Every other failed LockFileEx is SQLITE_BUSY in winLock.
                Err(_) => Ok(false),
            }
        }

        fn unlock(&self, start: u64, len: u64) {
            let _ = gosys::filelock::unlock_file_ex(self.0, start, len);
        }
    }

    pub(super) fn take(f: &File, level: &Cell<Level>, want: Level) -> Result<bool> {
        let mut cur = level.get();
        let r = winproto::lock(&Win(f), &mut cur, want, &mut || {
            std::thread::sleep(std::time::Duration::from_millis(1))
        });
        level.set(cur);
        r
    }

    pub(super) fn unlock(f: &File, level: &Cell<Level>) {
        let mut cur = level.get();
        let _ = winproto::unlock(&Win(f), &mut cur, Level::No);
        level.set(cur);
    }
}

/// Whether whole-file copies go around the lock bytes (windows: they are mandatory-locked).
const SKIP_LOCK_BYTES: bool = cfg!(windows);

/// An open, locked database file.
struct Handle {
    file: File,
    path: PathBuf,
    busy: i64,
    /// The connection takes no locks (`nolock=1`, `unix-none`; the dot-file lock is
    /// SQLite's own directory, not a byte range).
    no_locks: bool,
    /// The lock level held (`unixFile.eFileLock` / `winFile.locktype`).
    level: std::cell::Cell<Level>,
}

impl Handle {
    /// Open read/write and take SHARED (waiting like the busy handler).
    fn open(path: &Path, busy: i64, no_locks: bool) -> Result<Handle> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| {
                go(format!(
                    "unable to open database file: {}",
                    go_errno(e.raw_os_error().unwrap_or(5))
                ))
            })?;
        let h = Handle {
            file,
            path: path.to_path_buf(),
            busy,
            no_locks,
            level: std::cell::Cell::new(Level::No),
        };
        h.wait(Level::Shared)?;
        Ok(h)
    }

    /// Take `want` once, without the busy handler (false: SQLITE_BUSY).
    fn try_take(&self, want: Level) -> Result<bool> {
        if self.no_locks {
            return Ok(true);
        }
        lock::take(&self.file, &self.level, want)
    }

    /// Take `want`, waiting like SQLite's busy handler.
    fn wait(&self, want: Level) -> Result<()> {
        if self.try_take(want)? {
            return Ok(());
        }
        busy_wait(self.busy, || Ok(!self.try_take(want)?)).map_err(|_| locked())
    }

    /// Drop every lock (`unixUnlock` / `winUnlock` to NO_LOCK).
    fn unlock_all(&self) {
        if !self.no_locks {
            lock::unlock(&self.file, &self.level);
        }
    }

    fn len(&self) -> Result<u64> {
        self.file
            .metadata()
            .map(|m| m.len())
            .map_err(|e| io_err(&e))
    }

    /// The pieces of `[off, off + n)` this platform reads and writes: on windows the
    /// mandatory-locked lock bytes are left out (they read as zeros and are never written).
    fn pieces(off: u64, n: usize) -> Vec<(u64, usize, usize)> {
        if SKIP_LOCK_BYTES {
            outside_lock_bytes(off, n)
        } else {
            vec![(off, 0, n)]
        }
    }

    fn read(&self, off: u64, n: usize) -> Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        for (at, from, len) in Handle::pieces(off, n) {
            if let Some(buf) = v.get_mut(from..from + len) {
                read_at(&self.file, at, buf).map_err(|e| io_err(&e))?;
            }
        }
        Ok(v)
    }

    fn write(&self, off: u64, data: &[u8]) -> Result<()> {
        for (at, from, len) in Handle::pieces(off, data.len()) {
            if let Some(buf) = data.get(from..from + len) {
                write_at(&self.file, at, buf).map_err(|e| io_err(&e))?;
            }
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        self.file.sync_all().map_err(|e| io_err(&e))
    }

    fn set_len(&self, n: u64) -> Result<()> {
        self.file.set_len(n).map_err(|e| io_err(&e))
    }

    /// A hot rollback journal is rolled back first (`pager_playback` under EXCLUSIVE, the
    /// journal deleted), as the first read of a connection that can write does.
    fn roll_back_hot_journal(&self) -> Result<()> {
        let jpath = side(&self.path, "-journal");
        let Ok(journal) = std::fs::read(&jpath) else {
            return Ok(());
        };
        self.wait(Level::Exclusive)?;
        let len = usize::try_from(self.len()?).map_err(|_| go("out of memory"))?;
        let db = self.read(0, len)?;
        let image = sqlite_catalog::rolled_back_image_of(db, journal)
            .map_err(crate::goscan::catalog_error)?;
        self.write(0, &image)?;
        self.set_len(image.len() as u64)?;
        self.sync()?;
        std::fs::remove_file(&jpath).map_err(|e| io_err(&e))?;
        Ok(())
    }

    /// The committed frames of the `-wal`, if it has any.
    fn wal(&self) -> Result<Option<sqlite_catalog::WalFrames>> {
        match std::fs::read(side(&self.path, "-wal")) {
            Ok(d) => sqlite_catalog::wal_frames(d).map_err(crate::goscan::catalog_error),
            Err(_) => Ok(None),
        }
    }

    /// Run `change` as one transaction (`wal`: in WAL mode, with `frames` as the newest
    /// version of their pages) and return what it commits.
    fn compute(
        &self,
        change: Change,
        wal: bool,
        frames: Option<&sqlite_catalog::WalFrames>,
    ) -> Result<Commit> {
        let len = self.len()?;
        let raw1 = self.read(0, 100)?;
        let p1: Vec<u8> = match frames.and_then(|w| w.pages.get(&1)) {
            Some(p) => p.get(..100).map(<[u8]>::to_vec).unwrap_or(raw1),
            None => raw1,
        };
        let empty = len == 0 && frames.is_none();
        let (ps, reserve, n_page) = if empty {
            (DEFAULT_PAGE_SIZE, 0, 0)
        } else {
            let b = |i: usize| u32::from(p1.get(i).copied().unwrap_or(0));
            let raw = b(16) << 8 | b(17);
            let ps = if raw == 1 { 65536 } else { raw };
            if !(512..=65536).contains(&ps) || ps & (ps - 1) != 0 {
                return Err(go("file is not a database"));
            }
            let n_file = match frames {
                Some(w) => w.n_page,
                None => u32::try_from(len.div_ceil(u64::from(ps))).unwrap_or(u32::MAX),
            };
            let hdr = b(28) << 24 | b(29) << 16 | b(30) << 8 | b(31);
            let valid = hdr != 0 && p1.get(24..28) == p1.get(92..96);
            let n = if valid { hdr } else { n_file };
            if n > n_file {
                return Err(go("database disk image is malformed"));
            }
            (ps, b(20), n)
        };
        let mut read = |n: u32| -> std::result::Result<Vec<u8>, sqlite_catalog::Error> {
            if let Some(p) = frames.and_then(|w| w.pages.get(&n)) {
                return Ok(p.clone());
            }
            let mut v = vec![0u8; ps as usize];
            read_at(&self.file, u64::from(n - 1) * u64::from(ps), &mut v)
                .map_err(|e| sqlite_catalog::Error::os("disk I/O error", &e))?;
            Ok(v)
        };
        let run =
            |read: &mut dyn FnMut(u32) -> std::result::Result<Vec<u8>, sqlite_catalog::Error>| {
                let mut t = Txn::new(read, ps, reserve, n_page, wal)?;
                match change {
                    Change::AutoVacuum(e) => {
                        if n_page == 0 {
                            t.set_auto_vacuum_flags(true, e == 2);
                        }
                        t.begin_write()?;
                        // setMeta6: only an auto-vacuum database gets the incremental flag.
                        if t.meta(BTREE_LARGEST_ROOT_PAGE)? != 0 {
                            t.update_meta(BTREE_INCR_VACUUM, u32::from(e == 2))?;
                        }
                    }
                    Change::Version(v) => {
                        t.set_version(v)?;
                    }
                }
                t.commit()
            };
        run(&mut read).map_err(crate::goscan::catalog_error)
    }

    /// Commit in rollback-journal mode: journal (synced), EXCLUSIVE, database pages
    /// (synced), then the journal ends as `mode` ends it.
    fn commit_rollback(&self, c: &Commit, mode: JournalMode) -> Result<()> {
        if c.pages.is_empty() {
            return Ok(());
        }
        let jpath = side(&self.path, "-journal");
        let journal = if mode.has_file() {
            let j = self.open_journal(&jpath)?;
            write_at(&j, 0, &journal_image(c, JOURNAL_NONCE)).map_err(|e| io_err(&e))?;
            j.sync_all().map_err(|e| io_err(&e))?;
            Some(j)
        } else {
            None
        };
        let r = self.wait(Level::Exclusive).and_then(|()| {
            let ps = u64::from(c.page_size);
            for (p, d) in &c.pages {
                self.write(u64::from(p - 1) * ps, d)?;
            }
            if c.truncate {
                self.set_len(u64::from(c.n_page) * ps)?;
            }
            self.sync()
        });
        // pager_end_transaction (also after a failed commit: the connection rolls back).
        if let Some(j) = journal {
            match mode {
                JournalMode::Truncate => {
                    j.set_len(0).map_err(|e| io_err(&e))?;
                    j.sync_all().map_err(|e| io_err(&e))?;
                }
                JournalMode::Persist => {
                    write_at(&j, 0, &[0u8; 28]).map_err(|e| io_err(&e))?;
                    j.sync_all().map_err(|e| io_err(&e))?;
                }
                _ => {
                    drop(j);
                    std::fs::remove_file(&jpath).map_err(|e| io_err(&e))?;
                }
            }
        }
        r
    }

    /// `unixOpen` of the journal: created with the database file's permission bits (and, for
    /// root, its owner), as `robust_open` sets them.
    fn open_journal(&self, jpath: &Path) -> Result<File> {
        let j = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(jpath)
            .map_err(|e| {
                go(format!(
                    "unable to open database file: {}",
                    go_errno(e.raw_os_error().unwrap_or(5))
                ))
            })?;
        let meta = self.file.metadata().map_err(|e| io_err(&e))?;
        if j.metadata().map(|m| m.len()).unwrap_or(1) == 0 {
            let _ = j.set_permissions(meta.permissions());
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if nix::unistd::geteuid().is_root() {
                    let _ = nix::unistd::fchown(
                        &j,
                        Some(nix::unistd::Uid::from_raw(meta.uid())),
                        Some(nix::unistd::Gid::from_raw(meta.gid())),
                    );
                }
            }
        }
        Ok(j)
    }

    /// Apply `pages` (the committed frames and the new pages) to the database file, cut it
    /// to `n_page` pages and remove the `-wal` and `-shm` files: what `sqlite3WalClose`
    /// leaves after its checkpoint (`walCheckpoint` + the delete).
    fn checkpoint_into_file(
        &self,
        frames: Option<&sqlite_catalog::WalFrames>,
        extra: &[(u32, Vec<u8>)],
        n_page: u32,
        ps: u32,
    ) -> Result<()> {
        let ps64 = u64::from(ps);
        if let Some(w) = frames {
            let mut pages: Vec<(&u32, &Vec<u8>)> =
                w.pages.iter().filter(|(p, _)| **p <= n_page).collect();
            pages.sort_by_key(|(p, _)| **p);
            for (p, d) in pages {
                if extra.iter().all(|(q, _)| q != p) {
                    self.write(u64::from(p - 1) * ps64, d)?;
                }
            }
        }
        for (p, d) in extra {
            self.write(u64::from(p - 1) * ps64, d)?;
        }
        if frames.is_some() || !extra.is_empty() {
            self.set_len(u64::from(n_page) * ps64)?;
            self.sync()?;
        }
        for sfx in ["-wal", "-shm"] {
            match std::fs::remove_file(side(&self.path, sfx)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_err(&e)),
            }
        }
        Ok(())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.unlock_all();
    }
}

/// One statement's write transaction in rollback-journal mode (`mode` is the connection's
/// journal mode when it commits). `hot`: a hot journal is rolled back first.
pub(crate) fn rollback_txn(
    path: &Path,
    busy: i64,
    no_locks: bool,
    hot: bool,
    mode: JournalMode,
    change: Change,
) -> Result<()> {
    let h = Handle::open(path, busy, no_locks)?;
    if hot {
        h.roll_back_hot_journal()?;
    }
    h.wait(Level::Reserved)?;
    let c = h.compute(change, false, None)?;
    h.commit_rollback(&c, mode)
}

/// One statement's write transaction in WAL mode. Alone (the EXCLUSIVE lock is free): the
/// result is what SQLite's last connection leaves after it closes (frames and new pages in
/// the database file, `-wal`/`-shm` removed). With other connections attached: the frames
/// are appended to the `-wal` (`crate::walappend`).
pub(crate) fn wal_txn(path: &Path, busy: i64, no_locks: bool, change: Change) -> Result<()> {
    let h = Handle::open(path, busy, no_locks)?;
    if !h.try_take(Level::Exclusive)? {
        // SQLite's writer does not need the database file's EXCLUSIVE lock in WAL mode.
        h.unlock_all();
        h.wait(Level::Shared)?;
        crate::walappend::append(path, busy, |frames| h.compute(change, true, frames))?;
        // sqlite3WalClose: the last connection to close checkpoints and removes the files.
        if h.try_take(Level::Exclusive)?
            && let Some(w) = h.wal()?
        {
            h.checkpoint_into_file(Some(&w), &[], w.n_page, w.page_size)?;
        }
        return Ok(());
    }
    let frames = h.wal()?;
    let c = h.compute(change, true, frames.as_ref())?;
    if c.pages.is_empty() {
        return Ok(());
    }
    h.checkpoint_into_file(frames.as_ref(), &c.pages, c.n_page, c.page_size)
}

/// `PRAGMA journal_mode = <mode>` on a WAL database: `sqlite3PagerCloseWal` (EXCLUSIVE
/// without the busy handler: another connection makes it `database is locked`; checkpoint;
/// `-wal` and `-shm` removed), then `sqlite3BtreeSetVersion(1)` committed in `mode`.
pub(crate) fn leave_wal(path: &Path, busy: i64, no_locks: bool, mode: JournalMode) -> Result<()> {
    let h = Handle::open(path, busy, no_locks)?;
    if !h.try_take(Level::Exclusive)? {
        return Err(locked());
    }
    let frames = h.wal()?;
    if let Some(w) = &frames {
        h.checkpoint_into_file(Some(w), &[], w.n_page, w.page_size)?;
    } else {
        h.checkpoint_into_file(None, &[], 0, 0)?;
    }
    let c = h.compute(Change::Version(1), false, None)?;
    h.commit_rollback(&c, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// One held windows lock: (handle, start, len, exclusive).
    type Held = (usize, u64, u64, bool);

    /// A model of windows byte-range locks (`LockFileEx` remarks): an exclusive lock overlaps
    /// no other lock, not even one of its own handle; a shared lock overlaps shared locks and
    /// exclusive locks of its own handle; an unlock names exactly one locked range.
    struct Model {
        held: RefCell<Vec<Held>>,
        not_locked: RefCell<usize>,
    }

    struct Handle<'a> {
        id: usize,
        m: &'a Model,
    }

    impl Ranges for Handle<'_> {
        fn lock(&self, start: u64, len: u64, exclusive: bool) -> Result<bool> {
            let mut held = self.m.held.borrow_mut();
            let overlaps = |&&(_, s, l, _): &&Held| s < start + len && start < s + l;
            let conflict = held
                .iter()
                .filter(overlaps)
                .any(|&(o, _, _, x)| exclusive || (x && o != self.id));
            if conflict {
                return Ok(false);
            }
            held.push((self.id, start, len, exclusive));
            Ok(true)
        }

        fn unlock(&self, start: u64, len: u64) {
            let mut held = self.m.held.borrow_mut();
            match held
                .iter()
                .position(|&(o, s, l, _)| o == self.id && s == start && l == len)
            {
                Some(i) => {
                    held.remove(i);
                }
                None => *self.m.not_locked.borrow_mut() += 1,
            }
        }
    }

    fn model() -> Model {
        Model {
            held: RefCell::new(Vec::new()),
            not_locked: RefCell::new(0),
        }
    }

    fn of(m: &Model, id: usize) -> Vec<(u64, u64, bool)> {
        let mut v: Vec<_> = m
            .held
            .borrow()
            .iter()
            .filter(|h| h.0 == id)
            .map(|&(_, s, l, x)| (s, l, x))
            .collect();
        v.sort_unstable();
        v
    }

    fn take(h: &Handle, cur: &mut Level, want: Level) -> bool {
        winproto::lock(h, cur, want, &mut || {}).unwrap_or(false)
    }

    const READ: (u64, u64, bool) = (SHARED_FIRST, SHARED_SIZE, false);
    const WRITE: (u64, u64, bool) = (SHARED_FIRST, SHARED_SIZE, true);
    const PENDING: (u64, u64, bool) = (PENDING_BYTE, 1, true);
    const RESERVED: (u64, u64, bool) = (RESERVED_BYTE, 1, true);

    #[test]
    fn win_lock_levels_take_sqlites_ranges() {
        let m = model();
        let a = Handle { id: 1, m: &m };
        let mut cur = Level::No;
        assert!(take(&a, &mut cur, Level::Shared));
        assert_eq!((cur, of(&m, 1)), (Level::Shared, vec![READ]));
        assert!(take(&a, &mut cur, Level::Reserved));
        assert_eq!(of(&m, 1), vec![RESERVED, READ]);
        assert!(take(&a, &mut cur, Level::Exclusive));
        assert_eq!(cur, Level::Exclusive);
        assert_eq!(of(&m, 1), vec![PENDING, RESERVED, WRITE]);
        // Already held: nothing changes.
        assert!(take(&a, &mut cur, Level::Reserved));
        assert_eq!(of(&m, 1).len(), 3);
        winproto::unlock(&a, &mut cur, Level::No).unwrap_or(());
        assert_eq!((cur, of(&m, 1)), (Level::No, vec![]));
        // winUnlock from EXCLUSIVE also drops the read lock it no longer holds (ignored).
        assert_eq!(*m.not_locked.borrow(), 1);
    }

    #[test]
    fn win_exclusive_waits_for_readers_and_blocks_new_ones() {
        let m = model();
        let (a, b, c) = (
            Handle { id: 1, m: &m },
            Handle { id: 2, m: &m },
            Handle { id: 3, m: &m },
        );
        let (mut la, mut lb, mut lc) = (Level::No, Level::No, Level::No);
        assert!(take(&a, &mut la, Level::Shared));
        assert!(take(&b, &mut lb, Level::Shared));
        assert!(take(&b, &mut lb, Level::Reserved));
        // A second writer: RESERVED is busy, the level stays SHARED.
        assert!(!take(&a, &mut la, Level::Reserved));
        assert_eq!(la, Level::Shared);
        // B's EXCLUSIVE is busy while A reads: B keeps PENDING and its read lock back.
        let mut sleeps = 0;
        assert!(
            !winproto::lock(&b, &mut lb, Level::Exclusive, &mut || sleeps += 1).unwrap_or(true)
        );
        assert_eq!(sleeps, 0);
        assert_eq!(
            (lb, of(&m, 2)),
            (Level::Pending, vec![PENDING, RESERVED, READ])
        );
        // A new reader is held off by PENDING (three tries, 1 ms apart).
        let mut sleeps = 0;
        assert!(!winproto::lock(&c, &mut lc, Level::Shared, &mut || sleeps += 1).unwrap_or(true));
        assert_eq!((sleeps, lc, of(&m, 3)), (2, Level::No, vec![]));
        // The busy handler retries from PENDING without the PENDING byte again.
        assert!(!take(&b, &mut lb, Level::Exclusive));
        winproto::unlock(&a, &mut la, Level::No).unwrap_or(());
        assert!(take(&b, &mut lb, Level::Exclusive));
        assert_eq!(of(&m, 2), vec![PENDING, RESERVED, WRITE]);
        assert!(!take(&c, &mut lc, Level::Shared));
        winproto::unlock(&b, &mut lb, Level::No).unwrap_or(());
        assert!(take(&c, &mut lc, Level::Shared));
        assert_eq!(of(&m, 2), vec![]);
    }

    #[test]
    fn win_shared_to_exclusive_directly_as_wal_close() {
        let m = model();
        let (a, b) = (Handle { id: 1, m: &m }, Handle { id: 2, m: &m });
        let (mut la, mut lb) = (Level::No, Level::No);
        assert!(take(&a, &mut la, Level::Shared));
        assert!(take(&b, &mut lb, Level::Shared));
        // SQLite 3.54.1 takes the PENDING byte only from RESERVED.
        assert!(!take(&b, &mut lb, Level::Exclusive));
        assert_eq!((lb, of(&m, 2)), (Level::Pending, vec![READ]));
        winproto::unlock(&b, &mut lb, Level::No).unwrap_or(());
        assert_eq!(of(&m, 2), vec![]);
        // Speculative unlocks of RESERVED and PENDING, as winUnlock makes them.
        assert_eq!(*m.not_locked.borrow(), 2);
        assert!(take(&b, &mut lb, Level::Shared));
        winproto::unlock(&a, &mut la, Level::No).unwrap_or(());
        assert!(take(&b, &mut lb, Level::Exclusive));
        assert_eq!(of(&m, 2), vec![WRITE]);
        // Back to SHARED keeps the read lock.
        winproto::unlock(&b, &mut lb, Level::Shared).unwrap_or(());
        assert_eq!((lb, of(&m, 2)), (Level::Shared, vec![READ]));
    }

    #[test]
    fn lock_bytes_are_left_out_of_whole_file_copies() {
        let lo = PENDING_BYTE;
        let hi = PENDING_BYTE + 512;
        assert_eq!(outside_lock_bytes(0, 4096), vec![(0, 0, 4096)]);
        assert_eq!(outside_lock_bytes(0, 0), vec![]);
        assert_eq!(outside_lock_bytes(lo, 512), vec![]);
        assert_eq!(outside_lock_bytes(hi, 10), vec![(hi, 0, 10)]);
        assert_eq!(outside_lock_bytes(lo - 10, 10), vec![(lo - 10, 0, 10)]);
        assert_eq!(
            outside_lock_bytes(lo - 4096, 8192),
            vec![(lo - 4096, 0, 4096), (hi, 4096 + 512, 4096 - 512)]
        );
        assert_eq!(outside_lock_bytes(lo + 1, 1000), vec![(hi, 511, 489)]);
        assert_eq!(outside_lock_bytes(lo - 1, 2), vec![(lo - 1, 0, 1)]);
    }
}
