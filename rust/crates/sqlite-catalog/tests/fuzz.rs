//! Robustness: mutated database images (and WAL images) never make the reader panic or loop;
//! every statement of the tbls driver answers rows, an SQLite error, or `Unsupported`.
//!
//! `SQLITE_CATALOG_FUZZ_ITERS` sets the number of mutated images (default 4000) and
//! `SQLITE_CATALOG_FUZZ_SEED` the generator seed.

#![allow(clippy::indexing_slicing)] // test code: an out-of-range index is a test bug

use std::fs;
use std::path::{Path, PathBuf};

use sqlite_catalog::{Database, Value, sql};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn seeds() -> Vec<(PathBuf, Vec<u8>, Option<Vec<u8>>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut out = Vec::new();
    for corpus in ["drivers", "formats", "heldout1"] {
        let Ok(rd) = fs::read_dir(root.join(corpus)) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        files.sort();
        for (k, p) in files.into_iter().enumerate() {
            let name = p.to_string_lossy().into_owned();
            if name.ends_with("-wal") || name.ends_with("-journal") {
                continue;
            }
            // heldout1 is large: take every fourth database.
            if corpus == "heldout1" && k % 4 != 0 {
                continue;
            }
            let Ok(b) = fs::read(&p) else { continue };
            if b.len() > 300_000 {
                continue;
            }
            let wal = fs::read(format!("{name}-wal")).ok();
            out.push((p, b, wal));
        }
    }
    out
}

fn text(v: &Value) -> String {
    match v {
        Value::Text(s) => s.clone(),
        Value::Integer(i) => i.to_string(),
        _ => String::new(),
    }
}

/// The driver's statement sequence (errors and Unsupported are fine).
fn exercise(db: &Database) {
    let _ = db.query(sql::VERSION, &[]);
    let Ok(tables) = db.query(sql::MASTER_TABLES, &[]) else {
        return;
    };
    for row in tables.rows.iter().take(40) {
        let name = row.first().map(text).unwrap_or_default();
        let _ = db.query(&format!("PRAGMA table_xinfo(`{name}`)"), &[]);
        let _ = db.query(&format!("PRAGMA foreign_key_list(`{name}`)"), &[]);
        let _ = db.query(sql::PK_COLUMNS, &[&name]);
        if let Ok(idx) = db.query(&format!("PRAGMA index_list(`{name}`)"), &[]) {
            for r in &idx.rows {
                let iname = r.get(1).map(text).unwrap_or_default();
                let _ = db.query(&format!("PRAGMA index_info(`{iname}`)"), &[]);
                let _ = db.query(sql::INDEX_SQL, &[&name, &iname]);
            }
        }
        let _ = db.query(sql::TRIGGERS, &[&name]);
    }
}

fn mutate(rng: &mut Rng, b: &mut Vec<u8>) {
    let n = 1 + rng.below(6);
    for _ in 0..n {
        if b.is_empty() {
            b.extend_from_slice(b"SQLite format 3\0");
        }
        let len = b.len();
        let ps = {
            let raw = (usize::from(b.get(16).copied().unwrap_or(0)) << 8)
                | usize::from(b.get(17).copied().unwrap_or(0));
            if raw == 1 {
                65536
            } else if raw >= 512 {
                raw
            } else {
                4096
            }
        };
        match rng.below(12) {
            0 => {
                let i = rng.below(len);
                if let Some(x) = b.get_mut(i) {
                    *x = rng.next() as u8;
                }
            }
            1 => {
                let i = rng.below(len);
                if let Some(x) = b.get_mut(i) {
                    *x ^= 1 << rng.below(8);
                }
            }
            2 => {
                // header field
                let i = 16 + rng.below(84);
                if let Some(x) = b.get_mut(i) {
                    *x = [0u8, 1, 2, 0x7f, 0x80, 0xff][rng.below(6)];
                }
            }
            3 => b.truncate(rng.below(len + 1)),
            4 => {
                let extra = rng.below(ps * 2);
                for _ in 0..extra {
                    b.push(rng.next() as u8);
                }
            }
            5 => {
                // copy one page over another
                let pages = len / ps;
                if pages > 1 {
                    let (i, j) = (rng.below(pages), rng.below(pages));
                    let src: Vec<u8> = b
                        .get(i * ps..(i + 1) * ps)
                        .map(<[u8]>::to_vec)
                        .unwrap_or_default();
                    if let Some(dst) = b.get_mut(j * ps..(j + 1) * ps) {
                        dst.copy_from_slice(&src);
                    }
                }
            }
            6 => {
                // zero a range
                let i = rng.below(len);
                let n = rng.below(64);
                for k in i..(i + n).min(len) {
                    if let Some(x) = b.get_mut(k) {
                        *x = 0;
                    }
                }
            }
            7 | 8 => {
                // change a character of schema SQL text
                let pos: Vec<usize> = b
                    .windows(6)
                    .enumerate()
                    .filter(|(_, w)| w.eq_ignore_ascii_case(b"create"))
                    .map(|(i, _)| i)
                    .collect();
                if !pos.is_empty() {
                    let i = pos[rng.below(pos.len())] + rng.below(120);
                    if let Some(x) = b.get_mut(i) {
                        let alphabet: &[u8] =
                            b"()\"'`[], ;.*=-+0123456789abcxyzASELECTFROMWHERE\x00\xff";
                        *x = alphabet[rng.below(alphabet.len())];
                    }
                }
            }
            9 => {
                // big-endian u32 somewhere: page numbers, counts
                let i = rng.below(len.saturating_sub(4).max(1));
                let v: u32 = [
                    0,
                    1,
                    2,
                    3,
                    (len / ps) as u32,
                    (len / ps) as u32 + 1,
                    u32::MAX,
                    rng.next() as u32,
                ][rng.below(8)];
                if let Some(dst) = b.get_mut(i..i + 4) {
                    dst.copy_from_slice(&v.to_be_bytes());
                }
            }
            10 => {
                // cell pointer of page 1
                let ncell = usize::from(b.get(103).copied().unwrap_or(0)) << 8
                    | usize::from(b.get(104).copied().unwrap_or(0));
                if ncell > 0 {
                    let off = 108 + 2 * rng.below(ncell);
                    let v = rng.next() as u16;
                    if let Some(dst) = b.get_mut(off..off + 2) {
                        dst.copy_from_slice(&v.to_be_bytes());
                    }
                }
            }
            _ => {
                // varint bytes: set high bits
                let i = rng.below(len);
                if let Some(x) = b.get_mut(i) {
                    *x |= 0x80;
                }
            }
        }
    }
}

#[test]
fn mutated_images_never_panic() {
    let iters: usize = std::env::var("SQLITE_CATALOG_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000);
    let seeds = seeds();
    assert!(seeds.len() > 100, "fixtures missing");
    let seed: u64 = std::env::var("SQLITE_CATALOG_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x5eed_1234_abcd_0001);
    let mut rng = Rng(seed | 1);
    let mut answered = 0usize;
    for _ in 0..iters {
        let (_, base, wal) = &seeds[rng.below(seeds.len())];
        let mut b = base.clone();
        let mut w = wal.clone();
        if let Some(w) = w.as_mut().filter(|_| rng.below(2) == 0) {
            mutate(&mut rng, w);
        } else {
            mutate(&mut rng, &mut b);
        }
        if let Ok(db) = Database::from_bytes(&b, w.as_deref()) {
            answered += 1;
            exercise(&db);
        }
    }
    eprintln!("{iters} mutated images, {answered} loaded");
}

#[test]
fn unmutated_seeds_load() {
    // Every seed except the hot-journal one loads from memory and answers.
    for (p, b, w) in seeds() {
        if p.ends_with("hot_journal.db") {
            // Mid-transaction image: only consistent with its journal rolled back.
            continue;
        }
        let db = Database::from_bytes(&b, w.as_deref());
        assert!(db.is_ok(), "{}: {:?}", p.display(), db.err());
        if let Ok(db) = db {
            exercise(&db);
        }
    }
}

#[test]
fn mutated_journals_never_panic() {
    // Hot rollback journals (the `journals` corpus) with mutated bytes: the playback never
    // panics or loops.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/journals");
    let mut pairs = Vec::new();
    for base in ["grow", "shrink", "alter"] {
        let (Ok(db), Ok(j)) = (
            fs::read(root.join(format!("{base}.db"))),
            fs::read(root.join(format!("{base}.db-journal"))),
        ) else {
            continue;
        };
        pairs.push((db, j));
    }
    assert!(!pairs.is_empty(), "journal fixtures missing");
    let iters: usize = std::env::var("SQLITE_CATALOG_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000)
        / 4;
    let mut rng = Rng(0x0dd_ba11_5eed_0003);
    for _ in 0..iters {
        let (db, j) = &pairs[rng.below(pairs.len())];
        let mut j = j.clone();
        mutate(&mut rng, &mut j);
        if let Ok(db) = Database::from_images(db, None, Some(&j)) {
            exercise(&db);
        }
    }
}
