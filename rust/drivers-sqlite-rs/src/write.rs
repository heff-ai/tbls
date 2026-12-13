//! The writes go-sqlite3 makes to the user's database when the DSN asks for them (ADR-029
//! point 3, approved): `_auto_vacuum=1|2` on an empty or auto-vacuum database, `_journal_mode`
//! into WAL (header bytes 18/19, page 1 of an empty file) and out of WAL (checkpoint, `-wal`
//! and `-shm` removed, header bytes 18/19, the journal file the new mode leaves). The pages
//! are computed by `sqlite_catalog::write` (SQLite's b-tree and pager rules, including the
//! full auto-vacuum at commit); this module takes SQLite's locks (unix: the `fcntl` byte
//! ranges of `unixLock`; Windows: a whole-file lock, see below), waits like SQLite's busy
//! handler, writes the rollback journal before the database file and syncs both.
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

/// SQLite's file locks on the database (`unixLock` / `unixUnlock`).
#[cfg(unix)]
mod lock {
    use super::*;
    use nix::fcntl::{FcntlArg, fcntl};
    use nix::libc::{F_RDLCK, F_UNLCK, F_WRLCK, SEEK_SET, c_short};

    const PENDING_BYTE: i64 = 0x4000_0000;
    const RESERVED_BYTE: i64 = PENDING_BYTE + 1;
    const SHARED_FIRST: i64 = PENDING_BYTE + 2;
    const SHARED_SIZE: i64 = 510;

    fn short<T: TryInto<c_short>>(v: T) -> Result<c_short> {
        v.try_into()
            .map_err(|_| go("sqlite: internal error: lock constant out of range"))
    }

    /// `F_SETLK`; false when another process holds a conflicting lock (SQLITE_BUSY).
    fn setlk<T: TryInto<c_short>>(f: &File, kind: T, start: i64, len: i64) -> Result<bool> {
        let fl = nix::libc::flock {
            l_type: short(kind)?,
            l_whence: short(SEEK_SET)?,
            l_start: start,
            l_len: len,
            l_pid: 0,
        };
        match fcntl(f, FcntlArg::F_SETLK(&fl)) {
            Ok(_) => Ok(true),
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EACCES) => Ok(false),
            Err(e) => Err(go(format!("disk I/O error: {}", go_errno(e as i32)))),
        }
    }

    /// SHARED: a read lock on PENDING while the shared range is read-locked.
    pub(super) fn shared(f: &File) -> Result<bool> {
        if !setlk(f, F_RDLCK, PENDING_BYTE, 1)? {
            return Ok(false);
        }
        let ok = setlk(f, F_RDLCK, SHARED_FIRST, SHARED_SIZE)?;
        setlk(f, F_UNLCK, PENDING_BYTE, 1)?;
        Ok(ok)
    }

    /// RESERVED.
    pub(super) fn reserved(f: &File) -> Result<bool> {
        setlk(f, F_WRLCK, RESERVED_BYTE, 1)
    }

    /// PENDING, then EXCLUSIVE (the PENDING lock stays while the shared range is busy).
    pub(super) fn exclusive(f: &File) -> Result<bool> {
        if !setlk(f, F_WRLCK, PENDING_BYTE, 1)? {
            return Ok(false);
        }
        setlk(f, F_WRLCK, SHARED_FIRST, SHARED_SIZE)
    }

    pub(super) fn unlock(f: &File) {
        let _ = setlk(f, F_UNLCK, PENDING_BYTE, 512);
    }
}

/// Windows: the win32 VFS locks byte ranges with `LockFileEx`, which `std` does not offer;
/// the whole-file exclusive lock of `File::try_lock` (also `LockFileEx`) conflicts with every
/// one of SQLite's locks, so holding it for the whole write excludes other connections the
/// same way (they see SQLITE_BUSY while it is held). Listed for a live Windows check.
#[cfg(windows)]
mod lock {
    use super::*;

    fn try_whole(f: &File) -> Result<bool> {
        match f.try_lock() {
            Ok(()) => Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => Ok(false),
            Err(std::fs::TryLockError::Error(e)) => Err(io_err(&e)),
        }
    }

    pub(super) fn shared(f: &File) -> Result<bool> {
        try_whole(f)
    }

    pub(super) fn reserved(_f: &File) -> Result<bool> {
        Ok(true)
    }

    pub(super) fn exclusive(_f: &File) -> Result<bool> {
        Ok(true)
    }

    pub(super) fn unlock(f: &File) {
        let _ = f.unlock();
    }
}

/// An open, locked database file.
struct Handle {
    file: File,
    path: PathBuf,
    busy: i64,
    /// The connection takes no locks (`nolock=1`, `unix-none`; the dot-file lock is
    /// SQLite's own directory, not a byte range).
    no_locks: bool,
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
        };
        h.wait(lock::shared)?;
        Ok(h)
    }

    fn wait(&self, mut take: impl FnMut(&File) -> Result<bool>) -> Result<()> {
        if self.no_locks || take(&self.file)? {
            return Ok(());
        }
        busy_wait(self.busy, || Ok(!take(&self.file)?)).map_err(|_| locked())
    }

    fn len(&self) -> Result<u64> {
        self.file
            .metadata()
            .map(|m| m.len())
            .map_err(|e| io_err(&e))
    }

    fn read(&self, off: u64, n: usize) -> Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        read_at(&self.file, off, &mut v).map_err(|e| io_err(&e))?;
        Ok(v)
    }

    fn write(&self, off: u64, data: &[u8]) -> Result<()> {
        write_at(&self.file, off, data).map_err(|e| io_err(&e))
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
        self.wait(lock::exclusive)?;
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
        let r = self.wait(lock::exclusive).and_then(|()| {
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
        if !self.no_locks {
            lock::unlock(&self.file);
        }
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
    h.wait(lock::reserved)?;
    let c = h.compute(change, false, None)?;
    h.commit_rollback(&c, mode)
}

/// One statement's write transaction in WAL mode. Alone (the EXCLUSIVE lock is free): the
/// result is what SQLite's last connection leaves after it closes (frames and new pages in
/// the database file, `-wal`/`-shm` removed). With other connections attached: the frames
/// are appended to the `-wal` (`crate::walappend`).
pub(crate) fn wal_txn(path: &Path, busy: i64, no_locks: bool, change: Change) -> Result<()> {
    let h = Handle::open(path, busy, no_locks)?;
    if !h.no_locks && !lock::exclusive(&h.file)? {
        // SQLite's writer does not need the database file's EXCLUSIVE lock in WAL mode.
        lock::unlock(&h.file);
        h.wait(lock::shared)?;
        crate::walappend::append(path, busy, |frames| h.compute(change, true, frames))?;
        // sqlite3WalClose: the last connection to close checkpoints and removes the files.
        if lock::exclusive(&h.file)?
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
    if !h.no_locks && !lock::exclusive(&h.file)? {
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
