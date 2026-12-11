"""D10 differential probe: hot rollback journals left by killed writers, Go ./tbls vs the
Rust front door.

Go's go-sqlite3 rolls a hot journal back into the database file (a write) before reading;
the Rust reader (`sqlite-catalog`) plays it back in memory and never writes. For every state:

1. the Rust front door runs `tbls out -t json sq://<db>` on a copy; every file (db, -journal,
   -wal, -shm) must be byte-identical before and after, and the run must not fall back to Go;
2. `rollback_image` (sqlite-catalog example) writes the file image of the in-memory rollback;
3. Go `./tbls` runs the same command on a fresh copy at the same path (rolling back by
   writing); stdout, stderr and exit code must equal the Rust run's, and when Go rolled a
   journal back without a WAL, the file Go left must equal the in-memory image byte for byte
   (the consistent snapshot: every page from the journal, header, page count and file size).

States: writers (`journal_writer.py`) killed with SIGKILL at random times in scenarios
`delete` (multi-page, multi-transaction, cache spills, synchronous OFF/NORMAL/FULL),
`persist`, `truncate`, `vacuum` (page-size changes), `wal`, `wal_to_delete` (WAL and
rollback-journal modes alternating); then damaged copies of hot journals (torn at random
offsets, a page checksum, the nonce, page data, nRec 0 / 0xffffffff, the page size and
sector size fields, the first byte zeroed) and WAL + journal combinations (a hot journal
next to a WAL from another state).

usage: python3 -I journal_probe.py --go ./tbls --rust rust/app/target/debug/tbls \\
           --image <target>/release/examples/rollback_image --work <scratch dir> \\
           [--kills 400] [--seed 1]
"""

import argparse
import hashlib
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIDES = ["", "-journal", "-wal", "-shm"]


def make_base(path, rnd):
    for s in SIDES:
        if os.path.exists(path + s):
            os.remove(path + s)
    con = sqlite3.connect(path, isolation_level=None)
    con.execute(f"PRAGMA page_size = {rnd.choice([512, 1024, 4096, 8192, 65536])}")
    con.execute("CREATE TABLE base (id INTEGER PRIMARY KEY, name TEXT NOT NULL, pad TEXT)")
    con.execute("CREATE INDEX base_name ON base (name)")
    con.execute("BEGIN")
    for k in range(rnd.randint(5, 120)):
        con.execute(
            f"CREATE TABLE seed_{k} (id INTEGER PRIMARY KEY, a TEXT DEFAULT '{'s' * rnd.randint(0, 500)}', "
            f"base_id INTEGER REFERENCES base (id))"
        )
    con.executemany(
        "INSERT INTO base (name, pad) VALUES (?, ?)",
        [(f"r{j}", "q" * rnd.randint(0, 3000)) for j in range(rnd.randint(10, 600))],
    )
    con.execute("COMMIT")
    con.close()


def snapshot(src, dst):
    os.makedirs(dst, exist_ok=True)
    for s in SIDES:
        if os.path.exists(src + s):
            shutil.copyfile(src + s, os.path.join(dst, "db.sqlite3" + s))


def hot(db):
    j = db + "-journal"
    return (
        os.path.exists(j)
        and os.path.getsize(j) > 0
        and os.path.getsize(db) > 0
        and open(j, "rb").read(1) != b"\0"
    )


def kill_states(work, n, rnd):
    """Yield one crashed state directory at a time (the caller deletes it after use)."""
    scenarios = ["delete", "delete", "persist", "truncate", "vacuum", "wal", "wal_to_delete"]
    tmp = os.path.join(work, "writer")
    os.makedirs(tmp, exist_ok=True)
    db = os.path.join(tmp, "w.db")
    for i in range(n):
        sc = scenarios[i % len(scenarios)]
        make_base(db, rnd)
        p = subprocess.Popen(
            [sys.executable, "-I", os.path.join(HERE, "journal_writer.py"), db, sc, str(rnd.randint(0, 10**9))],
            stderr=subprocess.DEVNULL,
        )
        time.sleep(rnd.uniform(0.005, 0.6 if sc != "vacuum" else 1.5))
        p.send_signal(signal.SIGKILL)
        p.wait()
        if hot(db) or os.path.exists(db + "-wal"):
            d = os.path.join(work, "states", f"k{i:04d}_{sc}")
            snapshot(db, d)
            yield d


def damaged(work, s, k, wal_state, rnd):
    """Damaged copies of hot state `s`, and a WAL from an earlier state next to its journal."""
    out = []
    if not hot(os.path.join(s, "db.sqlite3")):
        return out
    j = open(os.path.join(s, "db.sqlite3-journal"), "rb").read()
    ps = int.from_bytes(j[24:28], "big") or 4096
    sector = int.from_bytes(j[20:24], "big") or 512
    nrec_room = max(0, (len(j) - sector) // (ps + 8))
    variants = {
        "torn": j[: rnd.randint(1, max(1, len(j) - 1))],
        "torn_page": j[: sector + rnd.randint(0, max(0, nrec_room - 1)) * (ps + 8) + rnd.randint(1, ps + 7)],
        "nonce": j[:12] + rnd.randbytes(4) + j[16:],
        "nrec0": j[:8] + b"\0\0\0\0" + j[12:],
        "nrec_ff": j[:8] + b"\xff\xff\xff\xff" + j[12:],
        "pagesize": j[:24] + rnd.choice([0, 1024, 3000, 65536, 131072]).to_bytes(4, "big") + j[28:],
        "sector": j[:20] + rnd.choice([0, 32, 1024, 4096, 100]).to_bytes(4, "big") + j[24:],
        "zero_first": b"\0" + j[1:],
    }
    if nrec_room > 0:
        r = rnd.randrange(nrec_room)
        at = sector + r * (ps + 8)
        ck = at + 4 + ps
        if ck + 4 <= len(j):
            variants["cksum"] = j[:ck] + bytes(b ^ 0x5A for b in j[ck : ck + 4]) + j[ck + 4 :]
        d = at + 4 + rnd.randrange(ps)
        if d < len(j):
            variants["pagedata"] = j[:d] + bytes([j[d] ^ 0xFF]) + j[d + 1 :]
    for name, data in variants.items():
        d = os.path.join(work, "states", f"m{k:04d}_{name}_" + os.path.basename(s))
        snapshot(os.path.join(s, "db.sqlite3"), d)
        with open(os.path.join(d, "db.sqlite3-journal"), "wb") as f:
            f.write(data)
        out.append(d)
    if wal_state is not None:
        d = os.path.join(work, "states", f"x{k:04d}_walplusjournal_" + os.path.basename(s))
        snapshot(os.path.join(s, "db.sqlite3"), d)
        with open(os.path.join(d, "db.sqlite3-wal"), "wb") as f:
            f.write(wal_state)
        out.append(d)
    return out


def digest(db):
    h = {}
    for s in SIDES:
        p = db + s
        h[s] = hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else None
    return h


def run(binary, db, env):
    p = subprocess.run(
        [binary, "out", "-t", "json", "sq://" + db],
        capture_output=True,
        env=env,
        timeout=120,
    )
    return p.returncode, p.stdout, p.stderr


def kind(s):
    b = os.path.basename(s)
    return b.split("_")[1] if b.startswith(("m", "x")) else "killed_" + b.split("_", 1)[1]


def check_state(a, s, ctx, stats, by_kind):
    run_dir, db, fb, env = ctx
    stats["states"] += 1
    kst = by_kind.setdefault(kind(s), {"states": 0, "identical": 0, "declined": 0, "mismatched": 0})
    kst["states"] += 1
    shutil.rmtree(run_dir, ignore_errors=True)
    snapshot(os.path.join(s, "db.sqlite3"), run_dir)
    was_hot = hot(db)
    has_wal = os.path.exists(db + "-wal")
    stats["hot"] += was_hot
    stats["wal"] += has_wal
    before = digest(db)
    if os.path.exists(fb):
        os.remove(fb)
    r = run(a.rust, db, env)
    declined = os.path.exists(fb) and os.path.getsize(fb) > 0
    # A declined run ran Go (which rolls back by writing): only a Rust answer is checked.
    if not declined and digest(db) != before:
        stats["rust_wrote"] += 1
        print("RUST WROTE", s)
    shutil.rmtree(run_dir, ignore_errors=True)
    snapshot(os.path.join(s, "db.sqlite3"), run_dir)
    img = os.path.join(a.work, "image")
    if os.path.exists(img):
        os.remove(img)
    has_img = subprocess.run([a.image, db, img], capture_output=True).returncode == 0
    if digest(db) != before:
        stats["rust_wrote"] += 1
        print("IMAGE WROTE", s)
    shutil.rmtree(run_dir, ignore_errors=True)
    snapshot(os.path.join(s, "db.sqlite3"), run_dir)
    g = run(a.go, db, dict(os.environ))
    stats["go_error"] += g[0] != 0
    if declined:
        stats["declined"] += 1
        kst["declined"] += 1
        print("DECLINED", s)
    elif r == g:
        stats["identical"] += 1
        kst["identical"] += 1
    else:
        stats["mismatched"] += 1
        kst["mismatched"] += 1
        print("MISMATCH", s, "go", g[0], g[2][:200], "rust", r[0], r[2][:200])
    rolled = was_hot and not hot(db)
    if rolled and not has_wal and has_img:
        stats["image_checked"] += 1
        if open(db, "rb").read() == open(img, "rb").read():
            stats["image_equal"] += 1
        else:
            stats["image_diff"] += 1
            print("IMAGE DIFFERS", s)
    if os.path.exists(img):
        os.remove(img)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--kills", type=int, default=400)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    shutil.rmtree(a.work, ignore_errors=True)
    os.makedirs(a.work)
    run_dir = os.path.join(a.work, "run")
    ctx = (run_dir, os.path.join(run_dir, "db.sqlite3"), os.path.join(a.work, "fallback.log"),
           dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=os.path.join(a.work, "fallback.log")))
    stats = {"states": 0, "hot": 0, "wal": 0, "identical": 0, "declined": 0, "mismatched": 0,
             "rust_wrote": 0, "image_checked": 0, "image_equal": 0, "image_diff": 0, "go_error": 0}
    by_kind = {}
    wal_state = None
    # Each state is checked and deleted at once (the files are megabytes each).
    for k, base_state in enumerate(kill_states(a.work, a.kills, rnd)):
        group = [base_state] + damaged(a.work, base_state, k, wal_state, rnd)
        w = os.path.join(base_state, "db.sqlite3-wal")
        if os.path.exists(w):
            wal_state = open(w, "rb").read()
        for s in group:
            check_state(a, s, ctx, stats, by_kind)
            shutil.rmtree(s, ignore_errors=True)
    for k in sorted(by_kind):
        print(f"{k:28s} {by_kind[k]}")
    print(stats)
    sys.exit(1 if stats["mismatched"] or stats["rust_wrote"] or stats["image_diff"] else 0)


if __name__ == "__main__":
    main()
