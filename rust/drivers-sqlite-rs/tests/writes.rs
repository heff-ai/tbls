//! ADR-029 point 3: the files go-sqlite3 leaves after `_journal_mode` / `_auto_vacuum`
//! writes, a missing file created and page 1 of an empty file, replayed against Go's
//! recording (`tests/fixtures/writes/writes.jsonl`, `gen.py.txt`): the driver's open +
//! analyze must leave byte-identical files (journal record checksums masked: SQLite draws
//! their nonce at random). The only allowed difference is the approved housekeeping SQLite
//! does on close without being asked: a `-wal` nothing was written to is checkpointed and
//! removed by Go and left untouched here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use drivers_sqlite_rs::Sqlite;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/writes")
}

fn sha256(data: &[u8]) -> String {
    // A small SHA-256 (FIPS 180-4) so the test needs no extra crate.
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// The hash `gen.py.txt` records: journal record checksums zeroed.
fn masked(dir: &Path, name: &str, data: &[u8]) -> String {
    if let Some(db) = name.strip_suffix("-journal")
        && data.len() > 512
    {
        let dbb = std::fs::read(dir.join(db)).unwrap_or_default();
        let mut ps = if dbb.len() >= 18 {
            usize::from(u16::from_be_bytes([dbb[16], dbb[17]]))
        } else {
            4096
        };
        if ps == 1 {
            ps = 65536;
        }
        let mut b = data.to_vec();
        let mut o = 512;
        while o + 8 + ps <= b.len() {
            b[o + 4 + ps..o + 8 + ps].copy_from_slice(&[0; 4]);
            o += 8 + ps;
        }
        return sha256(&b);
    }
    sha256(data)
}

fn state(dir: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let n = e.file_name().to_string_lossy().into_owned();
        let d = std::fs::read(e.path()).unwrap();
        m.insert(n.clone(), masked(dir, &n, &d));
    }
    m
}

#[test]
fn writes_leave_the_files_go_leaves() {
    let fx = fixtures();
    let base = std::env::temp_dir().join(format!("w1-writes-{}", std::process::id()));
    let mut identical = 0;
    let mut housekeeping = 0;
    let mut failures = Vec::new();
    let text = std::fs::read_to_string(fx.join("writes.jsonl")).unwrap();
    for (i, line) in text.lines().enumerate() {
        let c: serde_json::Value = serde_json::from_str(line).unwrap();
        let dir = base.join(i.to_string());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let files: Vec<String> = c["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        for f in &files {
            std::fs::copy(fx.join(f), dir.join(f)).unwrap();
        }
        let dsn = format!("{}/{}", dir.display(), c["dsn"].as_str().unwrap());
        let r = Sqlite::open(&dsn).and_then(|d| {
            let mut s = schema_rs::Schema::new();
            s.name = "x".into();
            d.analyze(&mut s)
        });
        let go_ok = c["go_ok"].as_bool().unwrap();
        let got = state(&dir);
        let want: BTreeMap<String, String> = c["files_after"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        if r.is_ok() != go_ok {
            failures.push(format!(
                "{}: ok {} vs Go {} ({:?})",
                c["dsn"],
                r.is_ok(),
                go_ok,
                r
            ));
            continue;
        }
        if let Err(e) = &r {
            let go_err = c["go_err"].as_str().unwrap();
            if !go_err.is_empty() && !go_err.contains(&e.to_string()) {
                failures.push(format!("{}: error {e} vs Go {go_err}", c["dsn"]));
                continue;
            }
        }
        if got == want {
            identical += 1;
            continue;
        }
        // Approved housekeeping deviation: Go checkpointed and removed a -wal nobody wrote to;
        // here it is left as it was.
        let wal = files.iter().find(|f| f.ends_with("-wal"));
        let untouched = wal.is_some_and(|w| {
            got.get(w.as_str()) == Some(&masked(&fx, w, &std::fs::read(fx.join(w)).unwrap()))
                && !want.contains_key(w.as_str())
        });
        if untouched {
            housekeeping += 1;
        } else {
            failures.push(format!("{}: files {got:?} vs Go {want:?}", c["dsn"]));
        }
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(identical >= 185, "identical {identical}");
    assert!(housekeeping <= 10, "housekeeping {housekeeping}");
    eprintln!("writes: {identical} identical, {housekeeping} housekeeping");
}

/// A WAL-mode write while another connection is attached (a Python sqlite3 connection holding
/// the database open): the frames are appended to the `-wal`, the wal-index is updated, the
/// other connection sees the new page 1 and can write afterwards, and the database file is
/// untouched (as with go-sqlite3). Skipped when no `python3` with sqlite3 is available.
#[test]
fn wal_write_with_another_connection_attached() {
    let ok = std::process::Command::new("python3")
        .args(["-c", "import sqlite3"])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipped: no python3 sqlite3");
        return;
    }
    let dir = std::env::temp_dir().join(format!("w1-walconc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("av_wal.db");
    std::fs::copy(fixtures().join("av_wal.db"), &db).unwrap();
    let before = std::fs::read(&db).unwrap();
    let script = r#"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute('select count(*) from a').fetchall()
print('ready', flush=True)
sys.stdin.readline()
ic = c.execute('pragma integrity_check').fetchall()[0][0]
print(ic, c.execute('pragma auto_vacuum').fetchall()[0][0], flush=True)
c.execute("insert into a(x) values ('z')")
print(c.execute('select count(*) from a').fetchall()[0][0], flush=True)
"#;
    use std::io::{BufRead, Write};
    let mut h = std::process::Command::new("python3")
        .args(["-c", script, db.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(h.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    let dsn = format!("{}?_auto_vacuum=2&_busy_timeout=300", db.display());
    let d = Sqlite::open(&dsn).unwrap();
    let mut s = schema_rs::Schema::new();
    s.name = "x".into();
    d.analyze(&mut s).unwrap();
    // The database file is untouched; the -wal holds the commits.
    assert_eq!(std::fs::read(&db).unwrap(), before);
    let wal = std::fs::read(dir.join("av_wal.db-wal")).unwrap();
    assert!(wal.len() > 32, "wal {}", wal.len());
    let mut stdin = h.stdin.take().unwrap();
    writeln!(stdin).unwrap();
    let mut l1 = String::new();
    out.read_line(&mut l1).unwrap();
    let mut l2 = String::new();
    out.read_line(&mut l2).unwrap();
    let _ = h.wait();
    assert_eq!(
        l1.trim(),
        "ok 2",
        "incremental auto-vacuum seen by the other connection"
    );
    assert_eq!(l2.trim(), "3");
    let _ = std::fs::remove_dir_all(&dir);
}
