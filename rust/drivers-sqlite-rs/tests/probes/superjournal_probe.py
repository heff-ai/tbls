"""D10 probe: hot journals of multi-database commits (a super-journal record): missing, empty,
existing, relative, badly named, a directory, and super-journals listing children (a
directory, the journal itself, one naming it back, one naming another). Go ./tbls vs the Rust
front door; the Rust run must leave every file (db, journal, super-journal) unchanged.

usage: python3 -I superjournal_probe.py <go tbls> <rust front door> <scratch dir>
"""
import hashlib, os, shutil, sqlite3, subprocess, sys
GO, RUST, W = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(W, exist_ok=True)
SIDES = ["", "-journal", "-wal", "-shm"]

def hot_state(d, seed):
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "db.sqlite3")
    for s in SIDES:
        if os.path.exists(p + s): os.remove(p + s)
    c = sqlite3.connect(p, isolation_level=None)
    c.execute("PRAGMA page_size=1024"); c.execute("PRAGMA journal_mode=DELETE")
    c.execute("CREATE TABLE base (id INTEGER PRIMARY KEY, x TEXT)")
    for k in range(40):
        c.execute(f"CREATE TABLE keep_{k} (id INTEGER PRIMARY KEY, a TEXT DEFAULT '{'k'*300}')")
    c.execute("PRAGMA cache_size=2")
    c.execute("BEGIN")
    for k in range(40):
        c.execute(f"DROP TABLE keep_{k}")
    for k in range(60 + seed):
        c.execute(f"CREATE TABLE new_{k} (id INTEGER PRIMARY KEY, b TEXT DEFAULT '{'n'*400}')")
    c.execute("INSERT INTO base (x) SELECT printf('%0500d', value) FROM generate_series(1, 200)") if False else None
    snap = os.path.join(d, "snap")
    os.makedirs(snap, exist_ok=True)
    for s in SIDES:
        if os.path.exists(p + s): shutil.copyfile(p + s, os.path.join(snap, "db.sqlite3" + s))
    c.execute("ROLLBACK"); c.close()
    return os.path.join(snap, "db.sqlite3")

def with_super(j, name):
    nb = name.encode()
    ck = 0
    for b in nb:
        ck = (ck + (b - 256 if b >= 128 else b)) & 0xFFFFFFFF
    magic = bytes([0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7])
    ps = int.from_bytes(j[24:28], "big")
    pgno = 0x40000000 // ps + 1
    return j + pgno.to_bytes(4, "big") + nb + len(nb).to_bytes(4, "big") + ck.to_bytes(4, "big") + magic

def digest(p):
    return {s: (hashlib.sha256(open(p + s, "rb").read()).hexdigest() if os.path.exists(p + s) else None) for s in SIDES}

def run(b, p, cwd, env):
    r = subprocess.run([b, "out", "-t", "json", "sq://" + p], capture_output=True, cwd=cwd, env=env, timeout=120)
    return r.returncode, r.stdout, r.stderr

stats = {"identical": 0, "mismatched": 0, "declined": 0, "rust_wrote": 0}
for seed in range(3):
    base = hot_state(os.path.join(W, f"s{seed}"), seed)
    j = open(base + "-journal", "rb").read()
    assert j[0] != 0, "journal not hot"
    sjdir = os.path.join(W, f"s{seed}", "sj"); os.makedirs(sjdir, exist_ok=True)
    exist_full = os.path.join(sjdir, "x-mj0A1B2C9D4"); open(exist_full, "wb").write(b"child\0")
    empty_full = os.path.join(sjdir, "e-mj0A1B2C9D5"); open(empty_full, "wb").close()
    variants = {
        "plain": j,
        "super_missing": with_super(j, os.path.join(sjdir, "gone-mj0A1B2C9D3")),
        "super_exists": with_super(j, exist_full),
        "super_empty": with_super(j, empty_full),
        "super_relative_exists": with_super(j, "rel-mj0A1B2C9D6"),
        "super_badname": with_super(j, os.path.join(sjdir, "gone-mj0A1B2CXD3")),
        "super_dir": with_super(j, sjdir + "/d-mj0A1B2C9D7"),
    }
    # super-journals listing children
    kids = {
        "child_dir": [sjdir + "/kid_dir"],
        "child_self": ["RUNJOURNAL"],
        "child_points_back": [sjdir + "/kid_back"],
        "child_points_elsewhere": [sjdir + "/kid_else"],
        "child_missing_then_dir": [sjdir + "/nope", "", sjdir + "/kid_dir"],
        "child_small": [sjdir + "/kid_small"],
    }
    os.makedirs(sjdir + "/kid_dir", exist_ok=True)
    open(sjdir + "/kid_small", "wb").write(b"abc")
    for kname, lst in kids.items():
        sname = os.path.join(sjdir, f"{kname}-mj0A1B2C9D8")
        variants["super_" + kname] = (with_super(j, sname), sname, lst)
    open(sjdir + "/kid_back", "wb").write(with_super(b"\x01" * 600, os.path.join(sjdir, "child_points_back-mj0A1B2C9D8")))
    open(sjdir + "/kid_else", "wb").write(with_super(b"\x01" * 600, os.path.join(sjdir, "other-mj0A1B2C9D8")))
    os.makedirs(os.path.join(sjdir, "d-mj0A1B2C9D7"), exist_ok=True)
    for name, data in variants.items():
        res = []
        for who, b in (("rust", RUST), ("go", GO)):
            run_dir = os.path.join(W, "run"); shutil.rmtree(run_dir, ignore_errors=True); os.makedirs(run_dir)
            open(os.path.join(run_dir, "rel-mj0A1B2C9D6"), "wb").write(b"x")
            p = os.path.join(run_dir, "db.sqlite3")
            shutil.copyfile(base, p)
            if isinstance(data, tuple):
                jd, sname, lst = data
                open(p + "-journal", "wb").write(jd)
                open(sname, "wb").write(b"\0".join(x.replace("RUNJOURNAL", p + "-journal").encode() for x in lst) + b"\0")
            else:
                open(p + "-journal", "wb").write(data)
            fb = os.path.join(W, "fb.log")
            if os.path.exists(fb): os.remove(fb)
            env = dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=fb)
            before = digest(p)
            sj_before = {f: open(os.path.join(sjdir, f), "rb").read() for f in os.listdir(sjdir) if os.path.isfile(os.path.join(sjdir, f))}
            r = run(b, p, run_dir, env)
            if who == "rust":
                if os.path.exists(fb) and os.path.getsize(fb): stats["declined"] += 1; print("DECLINED", seed, name)
                sj_after = {f: open(os.path.join(sjdir, f), "rb").read() for f in os.listdir(sjdir) if os.path.isfile(os.path.join(sjdir, f))}
                if digest(p) != before or sj_after != sj_before: stats["rust_wrote"] += 1; print("RUST WROTE", seed, name)
            res.append(r)
        # Rolled back (the 40 keep_ tables) or not (the new_ tables)?
        out = res[1][1]
        what = "rolled-back" if b'"keep_0"' in out else ("new" if b'"new_0"' in out else f"rc={res[1][0]} {res[1][2][:80]!r}")
        if res[0] == res[1]:
            stats["identical"] += 1; print("ok", seed, name, what)
        else:
            stats["mismatched"] += 1; print("MISMATCH", seed, name, what, res[0][0], res[0][2][:200], res[1][0], res[1][2][:200])
print(stats)
