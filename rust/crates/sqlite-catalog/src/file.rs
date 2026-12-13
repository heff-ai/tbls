//! Read-only access to the SQLite 3 file format: the database header (page size, reserved
//! bytes, text encoding, database size), committed frames of a `-wal` file (the recovery
//! `walIndexRecover` does), table and index B-trees with overflow chains, and records.
//!
//! Every inconsistency is reported as `Error::Sqlite` ("database disk image is
//! malformed" in SQLite), never as a panic: all offsets are checked, page cycles and depth are
//! bounded, and arithmetic is checked.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::rc::Rc;

use crate::Error;

/// One SQLite value (a record field).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

/// One row of `sqlite_schema`.
#[derive(Debug, Clone, PartialEq)]
pub struct MasterRow {
    pub rowid: i64,
    pub typ: Value,
    pub name: Value,
    pub tbl_name: Value,
    pub rootpage: Value,
    pub sql: Value,
    /// In a UTF-16 database: the stored code units of `name` and `tbl_name` (TEXT values),
    /// which SQLite compares with a bound parameter after translating it to UTF-16.
    pub utf16: Option<Box<(Vec<u16>, Vec<u16>)>>,
}

fn malformed(what: impl std::fmt::Display) -> Error {
    // SQLITE_CORRUPT: SQLite's message carries no detail.
    let _ = what.to_string();
    Error::Sqlite("database disk image is malformed".into())
}

fn be16(b: &[u8], at: usize) -> Option<u32> {
    let x = b.get(at..at + 2)?;
    Some(u32::from(u16::from_be_bytes([*x.first()?, *x.get(1)?])))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let x = b.get(at..at + 4)?;
    Some(u32::from_be_bytes([
        *x.first()?,
        *x.get(1)?,
        *x.get(2)?,
        *x.get(3)?,
    ]))
}

/// SQLite varint at `b[at..]`: (value, length).
pub fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..8 {
        let c = *b.get(at + i)?;
        v = (v << 7) | u64::from(c & 0x7f);
        if c & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    let c = *b.get(at + 8)?;
    Some(((v << 8) | u64::from(c), 9))
}

/// Where the bytes of the database file come from: a file read on demand, or an in-memory
/// image.
enum Base {
    File(File),
    Mem(Vec<u8>),
}

/// The database file as the pager sees it: the base bytes, plus the pages a hot-journal
/// rollback would have written (kept in memory: this reader never writes) and the size the
/// rollback would have truncated or extended the file to.
struct Source {
    base: Base,
    /// Logical file size.
    len: u64,
    /// Base bytes at or past this offset were truncated away (they read as zero).
    cut: u64,
    /// Page size of `patches` (the journal's page size).
    patch_size: u64,
    /// Written pages by offset / `patch_size`.
    patches: HashMap<u64, Vec<u8>>,
}

impl Source {
    fn new(base: Base) -> Source {
        let len = match &base {
            Base::File(f) => f.metadata().map(|m| m.len()).unwrap_or(0),
            Base::Mem(v) => v.len() as u64,
        };
        Source {
            base,
            len,
            cut: len,
            patch_size: 0,
            patches: HashMap::new(),
        }
    }

    fn len(&self) -> u64 {
        self.len
    }

    /// Read `buf.len()` bytes at `off`; bytes past the end read as zero (SQLite's short read).
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), Error> {
        buf.fill(0);
        let end = off.saturating_add(buf.len() as u64);
        let base_end = end.min(self.cut).min(self.len);
        if base_end > off {
            let n = usize::try_from(base_end - off).unwrap_or(0);
            if let Some(dst) = buf.get_mut(..n) {
                read_base(&mut self.base, off, dst)?;
            }
        }
        if self.patch_size > 0 && !self.patches.is_empty() {
            let ps = self.patch_size;
            let mut k = off / ps;
            while k.saturating_mul(ps) < end.min(self.len) {
                if let Some(page) = self.patches.get(&k) {
                    let p_start = k * ps;
                    let from = off.max(p_start);
                    let to = end.min(p_start + ps).min(self.len);
                    if to > from {
                        let (a, b) = ((from - off) as usize, (to - off) as usize);
                        let (c, d) = ((from - p_start) as usize, (to - p_start) as usize);
                        if let (Some(dst), Some(src)) = (buf.get_mut(a..b), page.get(c..d)) {
                            dst.copy_from_slice(src);
                        }
                    }
                }
                k += 1;
            }
        }
        Ok(())
    }

    /// `sqlite3OsWrite` of one journal page (kept in memory).
    fn write_page(&mut self, k: u64, data: Vec<u8>) {
        self.len = self.len.max((k + 1) * self.patch_size);
        self.patches.insert(k, data);
    }

    /// `sqlite3OsTruncate`.
    fn truncate(&mut self, size: u64) {
        if size < self.len {
            self.len = size;
            self.cut = self.cut.min(size);
        }
    }
}

fn read_base(base: &mut Base, off: u64, buf: &mut [u8]) -> Result<(), Error> {
    match base {
        Base::Mem(v) => {
            let Ok(start) = usize::try_from(off) else {
                return Ok(());
            };
            if let Some(src) = v.get(start..) {
                let n = src.len().min(buf.len());
                if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
                    d.copy_from_slice(s);
                }
            }
            Ok(())
        }
        Base::File(f) => {
            f.seek(SeekFrom::Start(off))
                .map_err(|e| Error::os("disk I/O error", &e))?;
            let mut got = 0;
            while got < buf.len() {
                let Some(rest) = buf.get_mut(got..) else {
                    break;
                };
                match f.read(rest) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(Error::os("disk I/O error", &e)),
                }
            }
            Ok(())
        }
    }
}

/// `aJournalMagic`.
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
/// `PENDING_BYTE`.
const PENDING_BYTE: u32 = 0x4000_0000;

/// `readSuperJournal`: the super-journal name recorded at the end of a journal, if valid.
pub fn super_journal_name(j: &[u8]) -> Option<Vec<u8>> {
    let sz = j.len();
    if sz < 16 {
        return None;
    }
    let len = be32(j, sz - 16)? as usize;
    // nSuper is 1 + mxPathname (512 for the unix VFS).
    if len >= 513 || len > sz - 16 || len == 0 {
        return None;
    }
    let mut cksum = be32(j, sz - 12)?;
    let magic = j.get(sz - 8..)?;
    let name = j.get(sz - 16 - len..sz - 16)?;
    for &c in name {
        // `cksum -= zOut[u]` with zOut a (signed) char array.
        cksum = cksum.wrapping_sub(i32::from(c as i8) as u32);
    }
    // sqlite3Strlen30 stops at a NUL; pagerIsSuperJrnlName checks "-mjXXXXXX9XX".
    let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    let z = name.get(..n)?;
    let ok_name = n >= 12
        && z.get(n - 12..n - 9) == Some(b"-mj".as_slice())
        && z.get(n - 3) == Some(&b'9')
        && z.get(n - 9..)
            .is_some_and(|t| t.iter().all(u8::is_ascii_hexdigit));
    if !ok_name || cksum != 0 || magic != JOURNAL_MAGIC {
        return None;
    }
    Some(z.to_vec())
}

/// `unixAccess(SQLITE_ACCESS_EXISTS)`: the file exists and is not an empty regular file.
fn access_exists(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| !m.is_file() || m.len() > 0)
}

/// `hasHotJournal` + `pager_playback(isHot = 1)`: what SQLite does to the database file
/// before a reader may read it when a hot rollback journal is present, applied to `src` in
/// memory. `page_size` is the pager's page size when the journal is played back (the header's
/// page size read when the database was opened, else 4096).
fn playback_journal(src: &mut Source, j: &[u8], page_size: u32) {
    // hasHotJournal: an empty database file means the journal is stale (SQLite deletes it);
    // otherwise the journal is hot when its first byte is not zero.
    if src.len() == 0 || j.first().is_none_or(|&b| b == 0) {
        return;
    }
    // A super-journal that does not exist means the transaction committed.
    if let Some(name) = super_journal_name(j) {
        #[cfg(unix)]
        let path = {
            use std::os::unix::ffi::OsStrExt;
            std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&name))
        };
        #[cfg(not(unix))]
        let path = std::path::PathBuf::from(String::from_utf8_lossy(&name).into_owned());
        if !access_exists(&path) {
            return;
        }
    }
    let sz_j = j.len() as u64;
    // setSectorSize: the unix VFS reports SQLITE_IOCAP_POWERSAFE_OVERWRITE, so 512.
    let mut sector: u64 = 512;
    let mut page_size = page_size;
    let mut journal_off: u64 = 0;
    let mut db_size: u32 = 0;
    let rd32 = |off: u64| -> Option<u32> {
        let o = usize::try_from(off).ok()?;
        be32(j, o)
    };
    loop {
        // readJournalHdr
        let hdr_off = if journal_off == 0 {
            0
        } else {
            (journal_off - 1) / sector * sector + sector
        };
        if hdr_off + sector > sz_j {
            return;
        }
        let Ok(h) = usize::try_from(hdr_off) else {
            return;
        };
        if j.get(h..h + 8) != Some(JOURNAL_MAGIC.as_slice()) {
            return;
        }
        let (Some(mut n_rec), Some(cksum_init), Some(mx_pg)) =
            (rd32(hdr_off + 8), rd32(hdr_off + 12), rd32(hdr_off + 16))
        else {
            return;
        };
        if hdr_off == 0 {
            let (Some(sec), Some(mut ps)) = (rd32(hdr_off + 20), rd32(hdr_off + 24)) else {
                return;
            };
            if ps == 0 {
                ps = page_size;
            }
            if !(512..=65536).contains(&ps)
                || !(32..=0x10000).contains(&sec)
                || !ps.is_power_of_two()
                || !sec.is_power_of_two()
            {
                return;
            }
            page_size = ps;
            sector = u64::from(sec);
        }
        journal_off = hdr_off + sector;
        let ps = u64::from(page_size);
        if n_rec == 0xffff_ffff {
            n_rec = u32::try_from((sz_j - sector) / (ps + 8)).unwrap_or(u32::MAX);
        }
        if journal_off == sector {
            // pager_truncate(mxPg)
            if src.patch_size == 0 {
                src.patch_size = ps;
            }
            let new_size = ps * u64::from(mx_pg);
            let cur = src.len();
            if cur > new_size {
                src.truncate(new_size);
            } else if cur + ps <= new_size && src.patch_size == ps {
                src.write_page(u64::from(mx_pg) - 1, vec![0u8; page_size as usize]);
            }
            db_size = mx_pg;
        }
        let lck_pgno = PENDING_BYTE / page_size + 1;
        for _ in 0..n_rec {
            // pager_playback_one_page; a short read ends the playback.
            let Some(pgno) = rd32(journal_off) else {
                return;
            };
            let data_at = journal_off + 4;
            let Some(data) = usize::try_from(data_at)
                .ok()
                .and_then(|d| j.get(d..d + page_size as usize))
            else {
                return;
            };
            journal_off += ps + 8;
            if pgno == 0 || pgno == lck_pgno {
                // SQLITE_DONE: nothing more to play back.
                journal_off = sz_j;
                break;
            }
            if pgno > db_size {
                continue;
            }
            let Some(cksum) = rd32(journal_off - 4) else {
                return;
            };
            // pager_cksum
            let mut sum = cksum_init;
            let mut i = page_size as usize - 200;
            while i > 0 {
                sum = sum.wrapping_add(u32::from(data.get(i).copied().unwrap_or(0)));
                i = i.saturating_sub(200);
            }
            if sum != cksum {
                journal_off = sz_j;
                break;
            }
            if src.patch_size == ps {
                src.write_page(u64::from(pgno) - 1, data.to_vec());
            }
        }
    }
}

/// Committed WAL frames: page number -> offset of the newest committed image in the WAL.
struct Wal {
    data: Vec<u8>,
    frames: HashMap<u32, usize>,
    /// Database size in pages after the last commit (`hdr.nPage`).
    n_page: u32,
}

/// `walChecksumBytes`.
fn wal_checksum(big_endian: bool, data: &[u8], s: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = s;
    for c in data.chunks_exact(8) {
        let word = |k: usize| -> u32 {
            let b = [
                c.get(k).copied().unwrap_or(0),
                c.get(k + 1).copied().unwrap_or(0),
                c.get(k + 2).copied().unwrap_or(0),
                c.get(k + 3).copied().unwrap_or(0),
            ];
            if big_endian {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        s0 = s0.wrapping_add(word(0)).wrapping_add(s1);
        s1 = s1.wrapping_add(word(4)).wrapping_add(s0);
    }
    (s0, s1)
}

/// `walIndexRecover`: the frames up to the last valid commit frame.
fn wal_recover(data: Vec<u8>) -> Result<Option<Wal>, Error> {
    let Some(h) = data.get(..32) else {
        return Ok(None);
    };
    let (Some(magic), Some(version), Some(sz_page)) = (be32(h, 0), be32(h, 4), be32(h, 8)) else {
        return Ok(None);
    };
    if magic & 0xFFFF_FFFE != 0x377f_0682
        || sz_page & sz_page.wrapping_sub(1) != 0
        || !(512..=65536).contains(&sz_page)
    {
        return Ok(None);
    }
    let big = magic & 1 == 1;
    let hdr = h.get(..24).unwrap_or_default();
    let mut sum = wal_checksum(big, hdr, (0, 0));
    if Some(sum.0) != be32(h, 24) || Some(sum.1) != be32(h, 28) {
        return Ok(None);
    }
    if version != 3_007_000 {
        // walIndexRecover: SQLITE_CANTOPEN; go-sqlite3 appends the thread's errno, which is
        // the ENOENT of SQLite's earlier probe for the journal (observed with the Go build:
        // `unable to open database file: no such file or directory`).
        return Err(Error::Os {
            prefix: "unable to open database file".into(),
            code: Some(2),
            detail: "no such file or directory".into(),
        });
    }
    let salt = h.get(16..24).map(<[u8]>::to_vec).unwrap_or_default();
    let ps = sz_page as usize;
    let frame_len = 24 + ps;
    let mut frames: HashMap<u32, usize> = HashMap::new();
    let mut pending: Vec<(u32, usize)> = Vec::new();
    let mut n_page = 0u32;
    let mut off = 32usize;
    while let Some(frame) = data.get(off..off + frame_len) {
        let (Some(pgno), Some(commit)) = (be32(frame, 0), be32(frame, 4)) else {
            break;
        };
        if frame.get(8..16) != Some(salt.as_slice()) || pgno == 0 {
            break;
        }
        sum = wal_checksum(big, frame.get(..8).unwrap_or_default(), sum);
        sum = wal_checksum(big, frame.get(24..).unwrap_or_default(), sum);
        if Some(sum.0) != be32(frame, 16) || Some(sum.1) != be32(frame, 20) {
            break;
        }
        pending.push((pgno, off + 24));
        if commit != 0 {
            for (p, o) in pending.drain(..) {
                frames.insert(p, o);
            }
            n_page = commit;
        }
        off += frame_len;
    }
    if frames.is_empty() {
        return Ok(None);
    }
    Ok(Some(Wal {
        data,
        frames,
        n_page,
    }))
}

/// What identifies a snapshot: the file header's change counter, the WAL size and the journal
/// size (for detecting a concurrent writer).
pub type Fingerprint = (Vec<u8>, u64, Option<u64>);

/// A database image opened for reading the schema.
pub struct Pager {
    src: Source,
    wal: Option<Wal>,
    pub page_size: usize,
    pub usable: usize,
    /// 1 UTF-8, 2 UTF-16le, 3 UTF-16be.
    pub encoding: u32,
    /// Database size in pages (0: empty database).
    pub n_pages: u32,
    /// The header's largest root page is not 0 (`pBt->autoVacuum`).
    pub auto_vacuum: bool,
    cache: HashMap<u32, Rc<Vec<u8>>>,
    /// The header bytes 24..28 and the WAL length when the snapshot was taken.
    pub fingerprint: Fingerprint,
    /// `PRAGMA database_list`'s file (set by the opener; empty for images).
    pub file_name: String,
    /// The connection is read-only (`sqlite3BtreeIsReadonly`: CHECK constraints are not
    /// loaded, so `integrity_check` does not test them).
    pub read_only: bool,
}

impl Pager {
    /// Open `path` read-only, with its committed `-wal` frames. A hot rollback journal is
    /// played back in memory first, as SQLite would roll it back before reading (the files
    /// are never written).
    ///
    /// `opts.immutable` (the `immutable=1` URI parameter): SQLite treats the file like a
    /// temporary database and reads it alone, without its `-wal` or `-journal`.
    /// `opts.read_only`: a hot journal cannot be rolled back (`SQLITE_READONLY_ROLLBACK`).
    pub fn open(path: &Path, opts: crate::OpenOptions) -> Result<Pager, Error> {
        let f = File::open(path).map_err(|e| Error::os("unable to open database file", &e))?;
        if opts.immutable {
            return Pager::new(Source::new(Base::File(f)), Vec::new(), None, false);
        }
        let side = |suffix: &str| {
            let mut p = path.as_os_str().to_os_string();
            p.push(suffix);
            std::path::PathBuf::from(p)
        };
        // The caller decided whether the -journal is hot (another process's RESERVED lock
        // makes it not hot: `opts.journal_not_hot`); one that is not a regular file is not
        // played back (the caller reports what SQLite does with it).
        let journal = match std::fs::metadata(side("-journal")) {
            Ok(m) if m.is_file() && !opts.journal_not_hot => std::fs::read(side("-journal")).ok(),
            _ => None,
        };
        let mut wal_data = Vec::new();
        if let Ok(mut w) = File::open(side("-wal")) {
            w.read_to_end(&mut wal_data)
                .map_err(|e| Error::os("disk I/O error", &e))?;
        }
        let mut p = Pager::new(
            Source::new(Base::File(f)),
            wal_data,
            journal,
            opts.read_only,
        )?;
        // The journal's size as `current_fingerprint` sees it (also when it cannot be read).
        p.fingerprint.2 = std::fs::metadata(side("-journal")).ok().map(|m| m.len());
        Ok(p)
    }

    /// The database file as this reader sees it after a hot journal's in-memory rollback
    /// (before the WAL): the bytes SQLite's `pager_playback` leaves in the file.
    pub fn file_image(&mut self) -> Result<Vec<u8>, Error> {
        let n = usize::try_from(self.src.len())
            // The image of a file that does not fit in memory (only on 32-bit hosts).
            .map_err(|_| Error::Sqlite("out of memory".into()))?;
        let mut v = vec![0u8; n];
        self.src.read_at(0, &mut v)?;
        Ok(v)
    }

    /// In-memory images of the database file, its `-wal` and its `-journal`.
    pub fn from_images(
        db: Vec<u8>,
        wal: Option<Vec<u8>>,
        journal: Option<Vec<u8>>,
    ) -> Result<Pager, Error> {
        Pager::new(
            Source::new(Base::Mem(db)),
            wal.unwrap_or_default(),
            journal,
            false,
        )
    }

    /// An in-memory database image (and WAL image).
    #[cfg(test)]
    pub fn from_bytes(db: Vec<u8>, wal: Option<Vec<u8>>) -> Result<Pager, Error> {
        Pager::from_images(db, wal, None)
    }

    fn new(
        mut src: Source,
        wal_data: Vec<u8>,
        journal: Option<Vec<u8>>,
        read_only: bool,
    ) -> Result<Pager, Error> {
        let wal_len = wal_data.len() as u64;
        let mut raw = vec![0u8; 28];
        src.read_at(0, &mut raw)?;
        let fingerprint = (
            raw.get(24..28).map(<[u8]>::to_vec).unwrap_or_default(),
            wal_len,
            journal.as_ref().map(|j| j.len() as u64),
        );
        if let Some(j) = &journal {
            // hasHotJournal: a non-empty database and a journal whose first byte is not 0;
            // a read-only connection cannot roll it back (pagerSharedLock).
            if read_only && src.len() > 0 && j.first().is_some_and(|&b| b != 0) {
                return Err(Error::Sqlite("attempt to write a readonly database".into()));
            }
            // sqlite3BtreeOpen read the header's page size (4096 when it is not valid).
            let b = |k: usize| u32::from(raw.get(k).copied().unwrap_or(0));
            let ps = (b(16) << 8) | (b(17) << 16);
            let ps = if (512..=65536).contains(&ps) && ps.is_power_of_two() {
                ps
            } else {
                4096
            };
            playback_journal(&mut src, j, ps);
        }
        let file_len = src.len();
        let mut p = Pager {
            src,
            wal: None,
            page_size: 4096,
            usable: 4096,
            encoding: 1,
            n_pages: 0,
            auto_vacuum: false,
            cache: HashMap::new(),
            fingerprint,
            file_name: String::new(),
            read_only,
        };
        if file_len == 0 {
            // An empty database (SQLite deletes a WAL that belongs to an empty file).
            return Ok(p);
        }
        if !wal_data.is_empty() {
            p.wal = wal_recover(wal_data)?;
        }
        // Page 1 as the pager sees it: from the WAL when a committed frame holds it.
        let mut h = vec![0u8; 100];
        match p
            .wal
            .as_ref()
            .and_then(|w| w.frames.get(&1).copied().map(|o| (w, o)))
        {
            Some((w, o)) => {
                let src = w
                    .data
                    .get(o..o + 100)
                    .ok_or_else(|| malformed("WAL frame"))?;
                h.copy_from_slice(src);
            }
            None => p.src.read_at(0, &mut h)?,
        }
        // lockBtree: nPage from the header when it is valid, else the file size.
        let get = |k: usize| h.get(k).copied().unwrap_or(0);
        let notadb = || Error::Sqlite("file is not a database".into());
        let page_size = (u32::from(get(16)) << 8) | (u32::from(get(17)) << 16);
        if h.get(..16) != Some(b"SQLite format 3\0".as_slice()) || get(19) > 2 {
            return Err(notadb());
        }
        if h.get(21..24) != Some([64u8, 32, 32].as_slice()) {
            return Err(notadb());
        }
        if page_size & page_size.wrapping_sub(1) != 0 || page_size > 65536 || page_size <= 256 {
            return Err(notadb());
        }
        let usable = page_size - u32::from(get(20));
        let n_page_file: u64 = match &p.wal {
            Some(w) if w.n_page > 0 => u64::from(w.n_page),
            _ => file_len.div_ceil(u64::from(page_size)),
        };
        let n_header = be32(&h, 28).unwrap_or(0);
        let n_page_hdr = if n_header == 0 || h.get(24..28) != h.get(92..96) {
            n_page_file
        } else {
            u64::from(n_header)
        };
        if n_page_hdr > n_page_file {
            return Err(Error::Sqlite("database disk image is malformed".into()));
        }
        if usable < 480 {
            return Err(notadb());
        }
        p.auto_vacuum = be32(&h, 52).unwrap_or(0) != 0;
        p.page_size = page_size as usize;
        p.usable = usable as usize;
        let n_page = n_page_hdr;
        p.n_pages = u32::try_from(n_page).map_err(|_| malformed("too many pages"))?;
        if let Some(w) = &p.wal
            && p.page_size != w.data.get(8..12).and_then(|b| be32(b, 0)).unwrap_or(0) as usize
        {
            // Valid frames of another page size than page 1 declares: corrupt.
            return Err(Error::Sqlite("database disk image is malformed".into()));
        }
        // sqlite3InitOne: schema format and text encoding.
        let file_format = be32(&h, 44).unwrap_or(0);
        // `(u8)meta[BTREE_FILE_FORMAT-1]`
        if file_format & 0xff > 4 {
            return Err(Error::Sqlite("unsupported file format".into()));
        }
        let enc = be32(&h, 56).unwrap_or(0) & 3;
        p.encoding = if enc == 0 { 1 } else { enc };
        Ok(p)
    }

    /// Re-read what identifies the snapshot (for detecting a concurrent writer).
    pub fn current_fingerprint(path: &Path, opts: crate::OpenOptions) -> Fingerprint {
        let mut head = vec![0u8; 28];
        if let Ok(mut f) = File::open(path) {
            let _ = f.read(&mut head);
        }
        let side_len = |suffix: &str| {
            let mut p = path.as_os_str().to_os_string();
            p.push(suffix);
            std::fs::metadata(std::path::PathBuf::from(p))
                .ok()
                .map(|m| m.len())
        };
        let head = head.get(24..28).map(<[u8]>::to_vec).unwrap_or_default();
        if opts.immutable {
            // Pager::open read neither side file.
            return (head, 0, None);
        }
        (head, side_len("-wal").unwrap_or(0), side_len("-journal"))
    }

    /// Page `n` (1-based).
    pub fn page(&mut self, n: u32) -> Result<Rc<Vec<u8>>, Error> {
        if n == 0 || n > self.n_pages {
            return Err(malformed(format!("page {n} out of range")));
        }
        if let Some(p) = self.cache.get(&n) {
            return Ok(p.clone());
        }
        if self.cache.len() > 100_000 {
            self.cache.clear();
        }
        let mut buf = vec![0u8; self.page_size];
        let from_wal = self
            .wal
            .as_ref()
            .and_then(|w| w.frames.get(&n).map(|o| (w, *o)));
        match from_wal {
            Some((w, o)) => {
                let src = w
                    .data
                    .get(o..o + self.page_size)
                    .ok_or_else(|| malformed("WAL frame"))?;
                buf.copy_from_slice(src);
            }
            None => {
                let off = u64::from(n - 1) * self.page_size as u64;
                self.src.read_at(off, &mut buf)?;
            }
        }
        let rc = Rc::new(buf);
        self.cache.insert(n, rc.clone());
        Ok(rc)
    }

    /// The payload of a cell: local bytes plus the overflow chain.
    fn payload(
        &mut self,
        page: &[u8],
        at: usize,
        len: usize,
        index: bool,
    ) -> Result<Vec<u8>, Error> {
        let u = self.usable;
        let max_local = if index {
            (u - 12) * 64 / 255 - 23
        } else {
            u - 35
        };
        let min_local = (u - 12) * 32 / 255 - 23;
        if len <= max_local {
            return page
                .get(at..at + len)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| malformed("cell payload out of page"));
        }
        let surplus = min_local + (len - min_local) % (u - 4);
        let local = if surplus <= max_local {
            surplus
        } else {
            min_local
        };
        let mut out = page
            .get(at..at + local)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| malformed("cell payload out of page"))?;
        let mut next = be32(page, at + local).ok_or_else(|| malformed("overflow pointer"))?;
        let mut hops = 0u32;
        while out.len() < len {
            hops += 1;
            if next == 0 || hops > self.n_pages {
                return Err(malformed("overflow chain"));
            }
            let ov = self.page(next)?;
            next = be32(&ov, 0).ok_or_else(|| malformed("overflow page"))?;
            let take = (len - out.len()).min(u - 4);
            out.extend_from_slice(
                ov.get(4..4 + take)
                    .ok_or_else(|| malformed("overflow page"))?,
            );
        }
        Ok(out)
    }

    /// Every (rowid, record payload) of the table B-tree rooted at `root`, in rowid order.
    pub fn table_rows(&mut self, root: u32) -> Result<Vec<(i64, Vec<u8>)>, Error> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        self.walk(root, false, 0, &mut seen, &mut |rowid, payload| {
            out.push((rowid, payload))
        })?;
        Ok(out)
    }

    /// Every record of the index B-tree rooted at `root`, in key order.
    pub fn index_rows(&mut self, root: u32) -> Result<Vec<Vec<u8>>, Error> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        self.walk(root, true, 0, &mut seen, &mut |_, payload| {
            out.push(payload)
        })?;
        Ok(out)
    }

    fn walk(
        &mut self,
        pgno: u32,
        index: bool,
        depth: u32,
        seen: &mut HashSet<u32>,
        emit: &mut dyn FnMut(i64, Vec<u8>),
    ) -> Result<(), Error> {
        if depth >= 20 || !seen.insert(pgno) {
            return Err(malformed("B-tree cycle or depth"));
        }
        let page = self.page(pgno)?;
        let h = if pgno == 1 { 100 } else { 0 };
        let kind = *page.get(h).ok_or_else(|| malformed("page header"))?;
        let ncell = be16(&page, h + 3).ok_or_else(|| malformed("page header"))? as usize;
        let (leaf, hdr) = match (kind, index) {
            (0x0d, false) | (0x0a, true) => (true, 8),
            (0x05, false) | (0x02, true) => (false, 12),
            _ => return Err(malformed(format!("page {pgno} has type {kind:#x}"))),
        };
        let cell_area = h + hdr + 2 * ncell;
        if ncell > (self.page_size - 8) / 6 || cell_area > self.usable {
            return Err(malformed("too many cells"));
        }
        if depth > 0 && ncell == 0 {
            // getAndInitPage: a child page must hold at least one cell.
            return Err(malformed(format!("empty child page {pgno}")));
        }
        let content_start = be16(&page, h + 5).ok_or_else(|| malformed("page header"))? as usize;
        let content_start = if content_start == 0 {
            65536
        } else {
            content_start
        };
        if ncell > 0 && content_start < cell_area {
            return Err(malformed("cell content area"));
        }
        for i in 0..ncell {
            let cp =
                be16(&page, h + hdr + 2 * i).ok_or_else(|| malformed("cell pointer"))? as usize;
            if cp < cell_area || cp >= self.usable {
                return Err(malformed("cell pointer"));
            }
            let mut at = cp;
            if !leaf {
                let child = be32(&page, at).ok_or_else(|| malformed("child pointer"))?;
                at += 4;
                if !index {
                    // Table interior cell: child pointer and integer key only.
                    varint(&page, at).ok_or_else(|| malformed("cell"))?;
                    self.walk(child, index, depth + 1, seen, emit)?;
                    continue;
                }
                self.walk(child, index, depth + 1, seen, emit)?;
            }
            let (plen, n) = varint(&page, at).ok_or_else(|| malformed("cell"))?;
            at += n;
            let mut rowid = 0i64;
            if !index {
                let (r, n) = varint(&page, at).ok_or_else(|| malformed("cell"))?;
                rowid = r as i64;
                at += n;
            }
            let plen = usize::try_from(plen).map_err(|_| malformed("payload size"))?;
            if plen > 1_000_000_000 {
                return Err(malformed("payload size"));
            }
            let payload = self.payload(&page, at, plen, index)?;
            emit(rowid, payload);
        }
        if !leaf {
            let right = be32(&page, h + 8).ok_or_else(|| malformed("right child"))?;
            self.walk(right, index, depth + 1, seen, emit)?;
        }
        Ok(())
    }

    /// The value of serial type `t` stored as `b` (`sqlite3VdbeSerialGet` as `OP_Column` does
    /// it: serial types 10 and 11 and a NaN are NULL; text converted from the database
    /// encoding).
    pub fn serial_value(&self, t: u32, b: &[u8]) -> Result<Value, Error> {
        let int = || -> i64 {
            let mut v: i64 = if b.first().is_some_and(|c| c & 0x80 != 0) {
                -1
            } else {
                0
            };
            for &c in b {
                v = (v << 8) | i64::from(c);
            }
            v
        };
        Ok(match t {
            0 | 10 | 11 => Value::Null,
            1..=6 => Value::Integer(int()),
            7 => {
                let f = f64::from_bits(int() as u64);
                if f.is_nan() {
                    Value::Null
                } else {
                    Value::Real(f)
                }
            }
            8 => Value::Integer(0),
            9 => Value::Integer(1),
            t if t % 2 == 0 => Value::Blob(b.to_vec()),
            _ => Value::Text(self.text(b)?),
        })
    }

    /// Decode a record into values (text converted from the database encoding).
    pub fn record(&self, p: &[u8]) -> Result<Vec<Value>, Error> {
        let (hlen, mut i) = varint(p, 0).ok_or_else(|| malformed("record header"))?;
        let hlen = usize::try_from(hlen).map_err(|_| malformed("record header"))?;
        if hlen > p.len() || hlen > 98307 || hlen < i {
            return Err(malformed("record header"));
        }
        let mut types = Vec::new();
        while i < hlen {
            let (t, n) = varint(p, i).ok_or_else(|| malformed("record header"))?;
            types.push(t);
            i += n;
        }
        if i != hlen {
            return Err(malformed("record header"));
        }
        let mut d = hlen;
        let mut out = Vec::with_capacity(types.len());
        for t in types {
            let int = |n: usize| -> Result<i64, Error> {
                let b = p.get(d..d + n).ok_or_else(|| malformed("record body"))?;
                let mut v: i64 = if b.first().is_some_and(|c| c & 0x80 != 0) {
                    -1
                } else {
                    0
                };
                for &c in b {
                    v = (v << 8) | i64::from(c);
                }
                Ok(v)
            };
            let (v, n) = match t {
                0 => (Value::Null, 0),
                1 => (Value::Integer(int(1)?), 1),
                2 => (Value::Integer(int(2)?), 2),
                3 => (Value::Integer(int(3)?), 3),
                4 => (Value::Integer(int(4)?), 4),
                5 => (Value::Integer(int(6)?), 6),
                6 => (Value::Integer(int(8)?), 8),
                7 => {
                    let bits = int(8)? as u64;
                    let f = f64::from_bits(bits);
                    (
                        if f.is_nan() {
                            Value::Null
                        } else {
                            Value::Real(f)
                        },
                        8,
                    )
                }
                8 => (Value::Integer(0), 0),
                9 => (Value::Integer(1), 0),
                10 | 11 => return Err(malformed("reserved serial type")),
                t => {
                    let n = usize::try_from((t - 12) / 2).map_err(|_| malformed("record body"))?;
                    let b = p.get(d..d + n).ok_or_else(|| malformed("record body"))?;
                    if t % 2 == 0 {
                        (Value::Blob(b.to_vec()), n)
                    } else {
                        (Value::Text(self.text(b)?), n)
                    }
                }
            };
            d += n;
            out.push(v);
        }
        if d > p.len() {
            return Err(malformed("record body"));
        }
        Ok(out)
    }

    /// `sqlite3_column_text`: the bytes of a TEXT value in UTF-8 (translated from UTF-16 by
    /// SQLite's own rules), held as Go holds them (see `text.rs`).
    fn text(&self, b: &[u8]) -> Result<String, Error> {
        Ok(match self.encoding {
            2 | 3 => crate::text::from_go_bytes(&crate::text::utf16_to_utf8(b, self.encoding == 3))
                .into_owned(),
            _ => crate::text::from_go_bytes(b).into_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        assert_eq!(varint(&[0x7f], 0), Some((0x7f, 1)));
        assert_eq!(varint(&[0x81, 0x00], 0), Some((0x80, 2)));
        assert_eq!(varint(&[0xff; 9], 0), Some((u64::MAX, 9)));
        assert_eq!(varint(&[0x81], 0), None);
    }

    #[test]
    fn empty_and_garbage() {
        let p = Pager::from_bytes(Vec::new(), None);
        assert!(p.is_ok_and(|p| p.n_pages == 0));
        assert!(matches!(
            Pager::from_bytes(b"hello".to_vec(), None),
            Err(Error::Sqlite(m)) if m == "file is not a database"
        ));
    }
}
