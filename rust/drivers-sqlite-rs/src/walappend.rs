//! A write transaction in WAL mode while other connections are attached (ADR-029 point 3):
//! SQLite's writer (`walTryBeginRead`, `sqlite3WalBeginWriteTransaction`, `walRestartLog`,
//! `sqlite3WalFrames`, `walIndexAppend`, `walIndexWriteHdr`) on the `-wal` file and the
//! wal-index in the `-shm` file, under the `-shm` byte locks (bytes 120..=128, the same for
//! both VFSes: unix `unixShmLock` with `fcntl`, windows `winShmLock` with `LockFileEx`). On
//! windows the `-shm` is read and written through a mapped view, as `winShmMap` does: locks
//! are mandatory there and `nBackfillAttempted` shares byte 128 with the DMS lock every
//! attached connection holds shared. The salts SQLite draws at random for a new or restarted
//! log are fixed here (deterministic files, class G).

use std::fs::File;
use std::path::{Path, PathBuf};

use schema_rs::{Error, Result};
use sqlite_catalog::write::Commit;

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

fn io_err(e: &std::io::Error) -> Error {
    go(format!(
        "disk I/O error: {}",
        crate::open::go_errno(e.raw_os_error().unwrap_or(5))
    ))
}

fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_os_string();
    p.push(suffix);
    PathBuf::from(p)
}

/// `WALINDEX_HDR_SIZE`: two `WalIndexHdr` copies and the `WalCkptInfo`.
const HDR_SIZE: usize = 136;
const PAGE_SIZE_SHM: usize = 32768;
const NPAGE: usize = 4096;
const NPAGE_ONE: usize = NPAGE - HDR_SIZE / 4;
const NSLOT: usize = 2 * NPAGE;
const READMARK_NOT_USED: u32 = 0xffff_ffff;
const WAL_MAGIC: u32 = 0x377f_0682;
const WAL_VERSION: u32 = 3_007_000;
/// The salts of a new log (random in SQLite).
const NEW_SALTS: [u32; 2] = [0x2c3a_d5f1, 0x0000_0000];

/// `WalIndexHdr` (native byte order in the `-shm` file).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Hdr {
    i_change: u32,
    is_init: u8,
    big_end_cksum: u8,
    sz_page: u16,
    mx_frame: u32,
    n_page: u32,
    frame_cksum: [u32; 2],
    salt: [u32; 2],
    cksum: [u32; 2],
}

fn ne32(b: &[u8], at: usize) -> u32 {
    let mut a = [0u8; 4];
    if let Some(s) = b.get(at..at + 4) {
        a.copy_from_slice(s);
    }
    u32::from_ne_bytes(a)
}

fn put_ne32(b: &mut [u8], at: usize, v: u32) {
    if let Some(s) = b.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_ne_bytes());
    }
}

fn be32(b: &[u8], at: usize) -> u32 {
    let mut a = [0u8; 4];
    if let Some(s) = b.get(at..at + 4) {
        a.copy_from_slice(s);
    }
    u32::from_be_bytes(a)
}

/// `walChecksumBytes`.
fn checksum(native: bool, big_endian: bool, data: &[u8], s: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = s;
    for c in data.chunks_exact(8) {
        let word = |k: usize| -> u32 {
            let mut a = [0u8; 4];
            if let Some(x) = c.get(k..k + 4) {
                a.copy_from_slice(x);
            }
            if native {
                u32::from_ne_bytes(a)
            } else if big_endian {
                u32::from_be_bytes(a)
            } else {
                u32::from_le_bytes(a)
            }
        };
        s0 = s0.wrapping_add(word(0)).wrapping_add(s1);
        s1 = s1.wrapping_add(word(4)).wrapping_add(s0);
    }
    (s0, s1)
}

impl Hdr {
    fn encode(&self) -> [u8; 48] {
        let mut b = [0u8; 48];
        put_ne32(&mut b, 0, 3_007_000);
        put_ne32(&mut b, 8, self.i_change);
        b[12] = self.is_init;
        b[13] = self.big_end_cksum;
        b[14..16].copy_from_slice(&self.sz_page.to_ne_bytes());
        put_ne32(&mut b, 16, self.mx_frame);
        put_ne32(&mut b, 20, self.n_page);
        put_ne32(&mut b, 24, self.frame_cksum[0]);
        put_ne32(&mut b, 28, self.frame_cksum[1]);
        put_ne32(&mut b, 32, self.salt[0]);
        put_ne32(&mut b, 36, self.salt[1]);
        put_ne32(&mut b, 40, self.cksum[0]);
        put_ne32(&mut b, 44, self.cksum[1]);
        b
    }

    fn decode(b: &[u8]) -> Hdr {
        Hdr {
            i_change: ne32(b, 8),
            is_init: b.get(12).copied().unwrap_or(0),
            big_end_cksum: b.get(13).copied().unwrap_or(0),
            sz_page: u16::from_ne_bytes([
                b.get(14).copied().unwrap_or(0),
                b.get(15).copied().unwrap_or(0),
            ]),
            mx_frame: ne32(b, 16),
            n_page: ne32(b, 20),
            frame_cksum: [ne32(b, 24), ne32(b, 28)],
            salt: [ne32(b, 32), ne32(b, 36)],
            cksum: [ne32(b, 40), ne32(b, 44)],
        }
    }

    /// `walIndexWriteHdr`'s checksum.
    fn seal(&mut self) {
        self.is_init = 1;
        let b = self.encode();
        let c = checksum(true, false, b.get(..40).unwrap_or_default(), (0, 0));
        self.cksum = [c.0, c.1];
    }

    fn page_size(&self) -> u32 {
        if self.sz_page == 1 {
            65536
        } else {
            u32::from(self.sz_page)
        }
    }
}

#[cfg(unix)]
mod shm_lock {
    use super::*;
    use nix::fcntl::{FcntlArg, fcntl};
    use nix::libc::{F_RDLCK, F_UNLCK, F_WRLCK, SEEK_SET, c_short};

    pub(super) const WRITE: i64 = 120;
    pub(super) const CKPT: i64 = 121;
    pub(super) const RECOVER: i64 = 122;
    pub(super) fn read(i: i64) -> i64 {
        123 + i
    }
    pub(super) const DMS: i64 = 128;

    fn s<T: TryInto<c_short>>(v: T) -> Result<c_short> {
        v.try_into()
            .map_err(|_| go("sqlite: internal error: lock constant"))
    }

    fn set<T: TryInto<c_short>>(f: &File, kind: T, start: i64, len: i64) -> Result<bool> {
        let fl = nix::libc::flock {
            l_type: s(kind)?,
            l_whence: s(SEEK_SET)?,
            l_start: start,
            l_len: len,
            l_pid: 0,
        };
        match fcntl(f, FcntlArg::F_SETLK(&fl)) {
            Ok(_) => Ok(true),
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EACCES) => Ok(false),
            Err(e) => Err(go(format!(
                "disk I/O error: {}",
                crate::open::go_errno(e as i32)
            ))),
        }
    }
    pub(super) fn excl(f: &File, at: i64, n: i64) -> Result<bool> {
        set(f, F_WRLCK, at, n)
    }
    pub(super) fn shared(f: &File, at: i64) -> Result<bool> {
        set(f, F_RDLCK, at, 1)
    }
    pub(super) fn unlock(f: &File, at: i64, n: i64) {
        let _ = set(f, F_UNLCK, at, n);
    }
}

/// Windows: `winShmSystemLock` / `winHandleLockTimeout` (`LockFileEx` with
/// `LOCKFILE_FAIL_IMMEDIATELY`; every failure is SQLITE_BUSY) at the same offsets.
#[cfg(windows)]
mod shm_lock {
    use super::*;

    pub(super) const WRITE: i64 = 120;
    pub(super) const CKPT: i64 = 121;
    pub(super) const RECOVER: i64 = 122;
    pub(super) fn read(i: i64) -> i64 {
        123 + i
    }
    pub(super) const DMS: i64 = 128;

    fn set(f: &File, exclusive: bool, at: i64, n: i64) -> Result<bool> {
        let (Ok(at), Ok(n)) = (u64::try_from(at), u64::try_from(n)) else {
            return Err(go("sqlite: internal error: lock constant"));
        };
        Ok(gosys::filelock::lock_file_ex(f, at, n, exclusive, true).unwrap_or(false))
    }
    pub(super) fn excl(f: &File, at: i64, n: i64) -> Result<bool> {
        set(f, true, at, n)
    }
    pub(super) fn shared(f: &File, at: i64) -> Result<bool> {
        set(f, false, at, 1)
    }
    pub(super) fn unlock(f: &File, at: i64, n: i64) {
        if let (Ok(at), Ok(n)) = (u64::try_from(at), u64::try_from(n)) {
            let _ = gosys::filelock::unlock_file_ex(f, at, n);
        }
    }
}

/// Positional read of up to `buf.len()` bytes (fewer at the end of the file).
fn pread(f: &File, off: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else {
            break;
        };
        #[cfg(unix)]
        let r = std::os::unix::fs::FileExt::read_at(f, rest, off + done as u64);
        #[cfg(windows)]
        let r = std::os::windows::fs::FileExt::seek_read(f, rest, off + done as u64);
        match r {
            Ok(0) => break,
            Ok(k) => done += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Positional write of all of `b`.
fn pwrite(f: &File, off: u64, b: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_all_at(f, b, off)
    }
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < b.len() {
            let Some(rest) = b.get(done..) else {
                break;
            };
            match std::os::windows::fs::FileExt::seek_write(f, rest, off + done as u64) {
                Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
                Ok(k) => done += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// The wal-index (`-shm`): unix reads and writes the file (`unixShmMap` maps it shared, which
/// is coherent with them); windows goes through a mapped view, as `winShmMap` does.
struct Shm {
    f: File,
}

impl Shm {
    fn read(&self, at: usize, n: usize) -> Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        if cfg!(windows) {
            // Bytes past the end read as zeros (a mapping would grow the file).
            let len = self.f.metadata().map(|m| m.len()).map_err(|e| io_err(&e))? as usize;
            let k = n.min(len.saturating_sub(at));
            if let Some(buf) = v.get_mut(..k) {
                Shm::read_view(&self.f, at, buf)?;
            }
        } else {
            pread(&self.f, at as u64, &mut v).map_err(|e| io_err(&e))?;
        }
        Ok(v)
    }

    fn write(&self, at: usize, b: &[u8]) -> Result<()> {
        if cfg!(windows) {
            Shm::write_view(&self.f, at, b)
        } else {
            pwrite(&self.f, at as u64, b).map_err(|e| io_err(&e))
        }
    }

    #[cfg(windows)]
    fn read_view(f: &File, at: usize, buf: &mut [u8]) -> Result<()> {
        gosys::filelock::read_mapped(f, at as u64, buf).map_err(|e| io_err(&e))
    }

    #[cfg(windows)]
    fn write_view(f: &File, at: usize, b: &[u8]) -> Result<()> {
        gosys::filelock::write_mapped(f, at as u64, b).map_err(|e| io_err(&e))
    }

    #[cfg(not(windows))]
    fn read_view(f: &File, at: usize, buf: &mut [u8]) -> Result<()> {
        pread(f, at as u64, buf).map(|_| ()).map_err(|e| io_err(&e))
    }

    #[cfg(not(windows))]
    fn write_view(f: &File, at: usize, b: &[u8]) -> Result<()> {
        pwrite(f, at as u64, b).map_err(|e| io_err(&e))
    }

    /// `unixLockSharedMemory` / `winLockSharedMemory` with the DMS lock held exclusively: the
    /// first connection empties the index. unix: `ftruncate` to 3 bytes (SQLite's marker of
    /// a legitimate truncation; its failure is SQLITE_IOERR_SHMOPEN); windows: truncate to 0,
    /// or when another process still maps the file, 8 zero bytes at the start
    /// (`winZeroSharedMemory`).
    fn reset(&self) -> Result<()> {
        match self.f.set_len(if cfg!(windows) { 0 } else { 3 }) {
            Ok(()) => Ok(()),
            Err(_) if cfg!(windows) => pwrite(&self.f, 0, &[0u8; 8]).map_err(|e| io_err(&e)),
            Err(e) => Err(io_err(&e)),
        }
    }

    /// `walIndexTryHdr`: the header when both copies agree and the checksum holds.
    fn header(&self) -> Result<Option<Hdr>> {
        let b = self.read(0, 96)?;
        let (h1, h2) = (
            b.get(..48).unwrap_or_default(),
            b.get(48..96).unwrap_or_default(),
        );
        if h1 != h2 {
            return Ok(None);
        }
        let h = Hdr::decode(h1);
        if h.is_init == 0 {
            return Ok(None);
        }
        let c = checksum(true, false, h1.get(..40).unwrap_or_default(), (0, 0));
        if [c.0, c.1] != h.cksum {
            return Ok(None);
        }
        Ok(Some(h))
    }

    /// `walIndexWriteHdr` (iChange already set): copy 2, then copy 1.
    fn write_header(&self, h: &mut Hdr) -> Result<()> {
        h.seal();
        let b = h.encode();
        self.write(48, &b)?;
        self.write(0, &b)
    }

    fn ckpt_u32(&self, field: usize) -> Result<u32> {
        Ok(ne32(&self.read(96 + 4 * field, 4)?, 0))
    }

    fn set_ckpt_u32(&self, field: usize, v: u32) -> Result<()> {
        self.write(96 + 4 * field, &v.to_ne_bytes())
    }

    /// `walHashGet` geometry for frame `i_frame`: (page offset, aPgno offset, iZero).
    fn hash_loc(i_frame: u32) -> (usize, usize, u32) {
        let f = i_frame as usize;
        let i_hash = (f + NPAGE - NPAGE_ONE - 1) / NPAGE;
        let base = i_hash * PAGE_SIZE_SHM;
        if i_hash == 0 {
            (base, base + HDR_SIZE, 0)
        } else {
            (base, base, (NPAGE_ONE + (i_hash - 1) * NPAGE) as u32)
        }
    }

    fn ensure_len(&self, n: usize) -> Result<()> {
        let len = self.f.metadata().map(|m| m.len()).map_err(|e| io_err(&e))?;
        if (len as usize) < n {
            self.f.set_len(n as u64).map_err(|e| io_err(&e))?;
        }
        Ok(())
    }

    /// `walIndexAppend`.
    fn append(&self, mx_frame: u32, i_frame: u32, pgno: u32) -> Result<()> {
        let (base, a_pgno, i_zero) = Shm::hash_loc(i_frame);
        self.ensure_len(base + PAGE_SIZE_SHM)?;
        let a_hash = base + 4 * NPAGE;
        let idx = (i_frame - i_zero) as usize;
        if idx == 1 {
            let n = a_hash + 2 * NSLOT - a_pgno;
            self.write(a_pgno, &vec![0u8; n])?;
        }
        if ne32(&self.read(a_pgno + 4 * (idx - 1), 4)?, 0) != 0 {
            self.cleanup_hash(mx_frame)?;
        }
        let mut hash = self.read(a_hash, 2 * NSLOT)?;
        let mut key = (pgno as usize).wrapping_mul(383) & (NSLOT - 1);
        let mut n_collide = idx;
        loop {
            let at = 2 * key;
            let v = u16::from_ne_bytes([
                hash.get(at).copied().unwrap_or(0),
                hash.get(at + 1).copied().unwrap_or(0),
            ]);
            if v == 0 {
                break;
            }
            if n_collide == 0 {
                return Err(go("database disk image is malformed"));
            }
            n_collide -= 1;
            key = (key + 1) & (NSLOT - 1);
        }
        self.write(a_pgno + 4 * (idx - 1), &pgno.to_ne_bytes())?;
        let slot = u16::try_from(idx).unwrap_or(0).to_ne_bytes();
        if let Some(s) = hash.get_mut(2 * key..2 * key + 2) {
            s.copy_from_slice(&slot);
        }
        self.write(a_hash + 2 * key, &slot)
    }

    /// `walCleanupHash`: forget index entries past `mx_frame` (left by a rolled-back writer).
    fn cleanup_hash(&self, mx_frame: u32) -> Result<()> {
        if mx_frame == 0 {
            return Ok(());
        }
        let (base, a_pgno, i_zero) = Shm::hash_loc(mx_frame);
        let a_hash = base + 4 * NPAGE;
        let i_limit = mx_frame - i_zero;
        let mut hash = self.read(a_hash, 2 * NSLOT)?;
        for k in 0..NSLOT {
            let v = u16::from_ne_bytes([
                hash.get(2 * k).copied().unwrap_or(0),
                hash.get(2 * k + 1).copied().unwrap_or(0),
            ]);
            if u32::from(v) > i_limit
                && let Some(s) = hash.get_mut(2 * k..2 * k + 2)
            {
                s.copy_from_slice(&[0, 0]);
            }
        }
        self.write(a_hash, &hash)?;
        let from = a_pgno + 4 * i_limit as usize;
        if from < a_hash {
            self.write(from, &vec![0u8; a_hash - from])?;
        }
        Ok(())
    }
}

/// The committed frames of the `-wal` up to the wal-index's `mxFrame` (the reader's
/// snapshot), newest version of each page.
fn snapshot_pages(wal: &[u8], hdr: &Hdr) -> sqlite_catalog::WalFrames {
    let ps = hdr.page_size() as usize;
    let mut pages = std::collections::HashMap::new();
    for i in 0..hdr.mx_frame as usize {
        let off = 32 + i * (24 + ps);
        let pgno = be32(wal, off);
        if let Some(d) = wal.get(off + 24..off + 24 + ps) {
            pages.insert(pgno, d.to_vec());
        }
    }
    sqlite_catalog::WalFrames {
        page_size: hdr.page_size(),
        n_page: hdr.n_page,
        pages,
    }
}

/// Append one transaction to the `-wal` of `path`. `compute` gets the snapshot the write
/// starts from (`None`: the database file alone) and returns the commit.
pub(crate) fn append(
    path: &Path,
    busy: i64,
    compute: impl FnOnce(Option<&sqlite_catalog::WalFrames>) -> Result<Commit>,
) -> Result<()> {
    let shm_path = side(path, "-shm");
    let wal_path = side(path, "-wal");
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&shm_path)
        .map_err(|e| io_err(&e))?;
    let shm = Shm { f };
    // unixOpenSharedMemory: the DMS lock, shared while other connections use the index.
    if shm_lock::excl(&shm.f, shm_lock::DMS, 1)? {
        let r = shm.reset();
        shm_lock::unlock(&shm.f, shm_lock::DMS, 1);
        r?;
    }
    if !shm_lock::shared(&shm.f, shm_lock::DMS)? {
        return Err(go("database is locked"));
    }
    let r = append_locked(&shm, &wal_path, busy, compute);
    for i in 0..5 {
        shm_lock::unlock(&shm.f, shm_lock::read(i), 1);
    }
    shm_lock::unlock(&shm.f, shm_lock::WRITE, 1);
    shm_lock::unlock(&shm.f, shm_lock::DMS, 1);
    r
}

fn append_locked(
    shm: &Shm,
    wal_path: &Path,
    busy: i64,
    compute: impl FnOnce(Option<&sqlite_catalog::WalFrames>) -> Result<Commit>,
) -> Result<()> {
    // The WRITER lock (the busy handler waits for another writer).
    let take_write = || shm_lock::excl(&shm.f, shm_lock::WRITE, 1);
    if !take_write()? {
        crate::open::busy_wait(busy, || Ok(!take_write()?))
            .map_err(|_| go("database is locked"))?;
    }
    let wal_data = std::fs::read(wal_path).unwrap_or_default();
    // pWal->nCkpt: set only by this connection's own recovery (or restart).
    let (mut hdr, mut n_ckpt) = match shm.header()? {
        Some(h) => (h, 0u32),
        None => (recover(shm, &wal_data)?, be32(&wal_data, 12)),
    };
    // walTryBeginRead: READ(0) when everything is backfilled, else a read mark at mxFrame.
    let n_backfill = shm.ckpt_u32(0)?;
    let mut read_lock = None;
    if n_backfill == hdr.mx_frame && shm_lock::shared(&shm.f, shm_lock::read(0))? {
        read_lock = Some(0);
    }
    if read_lock.is_none() {
        let mut best: Option<(i64, u32)> = None;
        for i in 1..5 {
            let m = shm.ckpt_u32(1 + i as usize)?;
            if m <= hdr.mx_frame && best.is_none_or(|(_, b)| m >= b) {
                best = Some((i, m));
            }
        }
        if best.is_none_or(|(_, m)| m < hdr.mx_frame) {
            for i in 1..5 {
                if shm_lock::excl(&shm.f, shm_lock::read(i), 1)? {
                    shm.set_ckpt_u32(1 + i as usize, hdr.mx_frame)?;
                    shm_lock::unlock(&shm.f, shm_lock::read(i), 1);
                    best = Some((i, hdr.mx_frame));
                    break;
                }
            }
        }
        let Some((i, _)) = best else {
            return Err(go("database is locked"));
        };
        if !shm_lock::shared(&shm.f, shm_lock::read(i))? {
            return Err(go("database is locked"));
        }
        read_lock = Some(i);
    }
    // walRestartLog: a fully backfilled log starts over when no reader uses it.
    if read_lock == Some(0)
        && hdr.mx_frame > 0
        && shm.ckpt_u32(0)? > 0
        && shm_lock::excl(&shm.f, shm_lock::read(1), 4)?
    {
        {
            n_ckpt = n_ckpt.wrapping_add(1);
            hdr.mx_frame = 0;
            hdr.salt = [hdr.salt[0].wrapping_add(1), NEW_SALTS[1]];
            hdr.i_change = hdr.i_change.wrapping_add(1);
            shm.write_header(&mut hdr)?;
            shm.set_ckpt_u32(0, 0)?; // nBackfill
            shm.set_ckpt_u32(2, 0)?; // aReadMark[1]
            for i in 3..6 {
                shm.set_ckpt_u32(i, READMARK_NOT_USED)?;
            }
            shm.set_ckpt_u32(8, 0)?; // nBackfillAttempted
            shm_lock::unlock(&shm.f, shm_lock::read(1), 4);
        }
    }
    let frames = (hdr.mx_frame > 0).then(|| snapshot_pages(&wal_data, &hdr));
    let c = compute(frames.as_ref())?;
    if c.pages.is_empty() {
        return Ok(());
    }
    let wal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(wal_path)
        .map_err(|e| io_err(&e))?;
    let ps = c.page_size as usize;
    let write_wal = |off: usize, b: &[u8]| -> Result<()> {
        pwrite(&wal, off as u64, b).map_err(|e| io_err(&e))
    };
    let mut sum = (hdr.frame_cksum[0], hdr.frame_cksum[1]);
    let big = cfg!(target_endian = "big");
    if hdr.mx_frame == 0 {
        // A new log: the WAL header (magic with the host's checksum byte order).
        if n_ckpt == 0 {
            hdr.salt = NEW_SALTS;
        }
        let mut h = Vec::with_capacity(32);
        h.extend_from_slice(&(WAL_MAGIC | u32::from(big)).to_be_bytes());
        h.extend_from_slice(&WAL_VERSION.to_be_bytes());
        h.extend_from_slice(&c.page_size.to_be_bytes());
        h.extend_from_slice(&n_ckpt.to_be_bytes());
        h.extend_from_slice(&hdr.salt[0].to_be_bytes());
        h.extend_from_slice(&hdr.salt[1].to_be_bytes());
        let s = checksum(false, big, &h, (0, 0));
        h.extend_from_slice(&s.0.to_be_bytes());
        h.extend_from_slice(&s.1.to_be_bytes());
        write_wal(0, &h)?;
        sum = s;
        hdr.big_end_cksum = u8::from(big);
        hdr.sz_page = if c.page_size == 65536 {
            1
        } else {
            u16::try_from(c.page_size).unwrap_or(0)
        };
    }
    let big_cksum = hdr.big_end_cksum != 0;
    let n = c.pages.len();
    let mut i_frame = hdr.mx_frame;
    for (k, (pgno, data)) in c.pages.iter().enumerate() {
        i_frame += 1;
        let commit = if k + 1 == n { c.n_page } else { 0 };
        let mut fh = Vec::with_capacity(24);
        fh.extend_from_slice(&pgno.to_be_bytes());
        fh.extend_from_slice(&commit.to_be_bytes());
        sum = checksum(false, big_cksum, &fh, sum);
        sum = checksum(false, big_cksum, data, sum);
        fh.extend_from_slice(&hdr.salt[0].to_be_bytes());
        fh.extend_from_slice(&hdr.salt[1].to_be_bytes());
        fh.extend_from_slice(&sum.0.to_be_bytes());
        fh.extend_from_slice(&sum.1.to_be_bytes());
        let off = 32 + (i_frame as usize - 1) * (24 + ps);
        write_wal(off, &fh)?;
        write_wal(off + 24, data)?;
    }
    for (k, (pgno, _)) in c.pages.iter().enumerate() {
        shm.append(hdr.mx_frame, hdr.mx_frame + 1 + k as u32, *pgno)?;
    }
    hdr.mx_frame = i_frame;
    hdr.n_page = c.n_page;
    hdr.frame_cksum = [sum.0, sum.1];
    hdr.i_change = hdr.i_change.wrapping_add(1);
    shm.write_header(&mut hdr)
}

/// `walIndexRecover`: rebuild the wal-index from the `-wal` (no valid header in the `-shm`).
fn recover(shm: &Shm, wal: &[u8]) -> Result<Hdr> {
    let mut hdr = Hdr::default();
    let magic = be32(wal, 0);
    let ps = be32(wal, 8);
    let valid_hdr = wal.len() >= 32
        && magic & 0xffff_fffe == WAL_MAGIC
        && ps.is_power_of_two()
        && (512..=65536).contains(&ps);
    if valid_hdr {
        let big = magic & 1 == 1;
        let mut sum = checksum(false, big, wal.get(..24).unwrap_or_default(), (0, 0));
        if [sum.0, sum.1] == [be32(wal, 24), be32(wal, 28)] && be32(wal, 4) == WAL_VERSION {
            hdr.big_end_cksum = u8::from(big);
            hdr.sz_page = if ps == 65536 { 1 } else { ps as u16 };
            hdr.salt = [be32(wal, 16), be32(wal, 20)];
            let ups = ps as usize;
            let mut pending: Vec<u32> = Vec::new();
            let mut i_frame = 0u32;
            let mut off = 32usize;
            while let Some(fr) = wal.get(off..off + 24 + ups) {
                let (pgno, commit) = (be32(fr, 0), be32(fr, 4));
                if pgno == 0 || [be32(fr, 8), be32(fr, 12)] != hdr.salt {
                    break;
                }
                sum = checksum(false, big, fr.get(..8).unwrap_or_default(), sum);
                sum = checksum(false, big, fr.get(24..).unwrap_or_default(), sum);
                if [sum.0, sum.1] != [be32(fr, 16), be32(fr, 20)] {
                    break;
                }
                pending.push(pgno);
                if commit != 0 {
                    for p in pending.drain(..) {
                        i_frame += 1;
                        shm.append(i_frame - 1, i_frame, p)?;
                    }
                    hdr.mx_frame = i_frame;
                    hdr.n_page = commit;
                    hdr.frame_cksum = [sum.0, sum.1];
                }
                off += 24 + ups;
            }
        }
    }
    hdr.i_change = 0;
    shm.ensure_len(PAGE_SIZE_SHM)?;
    shm.write_header(&mut hdr)?;
    shm.set_ckpt_u32(0, 0)?;
    shm.set_ckpt_u32(8, hdr.mx_frame)?;
    shm.set_ckpt_u32(1, 0)?;
    for i in 1..5usize {
        if shm_lock::excl(&shm.f, shm_lock::read(i as i64), 1)? {
            let v = if i == 1 && hdr.mx_frame > 0 {
                hdr.mx_frame
            } else {
                READMARK_NOT_USED
            };
            shm.set_ckpt_u32(1 + i, v)?;
            shm_lock::unlock(&shm.f, shm_lock::read(i as i64), 1);
        }
    }
    let _ = (shm_lock::CKPT, shm_lock::RECOVER);
    Ok(hdr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip_and_seal() {
        let mut h = Hdr {
            i_change: 3,
            sz_page: 4096,
            mx_frame: 7,
            n_page: 5,
            frame_cksum: [1, 2],
            salt: [3, 4],
            ..Hdr::default()
        };
        h.seal();
        let b = h.encode();
        assert_eq!(Hdr::decode(&b), h);
        assert_eq!(h.is_init, 1);
    }

    #[test]
    fn hash_locations_as_sqlite() {
        assert_eq!(Shm::hash_loc(1), (0, HDR_SIZE, 0));
        assert_eq!(Shm::hash_loc(NPAGE_ONE as u32), (0, HDR_SIZE, 0));
        assert_eq!(
            Shm::hash_loc(NPAGE_ONE as u32 + 1),
            (PAGE_SIZE_SHM, PAGE_SIZE_SHM, NPAGE_ONE as u32)
        );
    }
}
