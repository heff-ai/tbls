"""D2 (ADR-017) probe: random views with many same-named columns, user columns named like
counter suffixes (a:5, A:5, a:, :5, a:05, x:1, a:4294967295, ...), quoted literals and nested
`*`. For every view the Rust front door's names must be unique (ASCII case folded), equal to C
SQLite's where SQLite draws no random suffix, and a possible SQLite answer otherwise (the
same uniqueness loop with some draw).

usage: python3 -I suffix_fuzz.py <rust front door> <scratch dir> <databases> <seed>
"""
import json, os, random, sqlite3, subprocess, sys
RUST = sys.argv[1]; WORK = sys.argv[2]; N = int(sys.argv[3]); seed = int(sys.argv[4])
rnd = random.Random(seed)
os.makedirs(WORK, exist_ok=True)

def base_len(name):
    b = name.encode()
    n = len(b)
    if n > 0:
        j = n - 1
        while j > 0 and 48 <= b[j] <= 57:
            j -= 1
        if b[j] == 0x3A:
            n = j
    return n

def low(s):
    return s.encode().lower()  # ASCII-only lowering of bytes

def check(initial, rust):
    used = set(); bad = []
    for i, init in enumerate(initial):
        name = init; cnt = 0; drew = False
        while low(name) in used:
            n = base_len(name.encode().decode()); bn = name.encode()[:n].decode()
            cnt = (cnt + 1) & 0xFFFFFFFF
            name = f"{bn}:{cnt}"
            if cnt > 3:
                # draw: any value.  If name free -> done; else next is bn:M for any M
                if low(name) not in used:
                    break
                r = rust[i]
                if r.startswith(bn + ":") and r[len(bn)+1:].isdigit() and str(int(r[len(bn)+1:])) == r[len(bn)+1:] and int(r[len(bn)+1:]) < 2**32 and low(r) not in used:
                    name = r
                else:
                    bad.append((i, init, rust[i], "draw-impossible"))
                    name = r
                break
        if name != rust[i]:
            bad.append((i, init, rust[i], name))
        used.add(low(rust[i]))
    return bad

ITEMS = ['a', 'A', 'b', 'B', 't.a', '"a"', '1 AS "a:5"', '1 AS "a:4"', '1 AS "a:1"', '1 AS "A:5"', '1 AS "a:"',
         '1 AS ":5"', '1 AS "a:05"', '1 AS "a:6"', '1 AS "a:7"', "'a:5'", '1 AS "b:5"', '1 AS "a:5:5"', 'a AS "a:3"',
         '1 AS "A:6"', '1 AS "x:1"', '1 AS x', '1 AS "x:2"', '1 AS "a:4294967295"', '1 AS "a:0"', '1 AS "a:10"']
stats = {"views": 0, "draws": 0, "bad": 0, "declined": 0, "sqlite_mismatch_nodraw": 0}
for k in range(N):
    path = os.path.join(WORK, f"d2_{seed}_{k}.db")
    if os.path.exists(path): os.remove(path)
    c = sqlite3.connect(path)
    c.execute('CREATE TABLE t (a INTEGER, b TEXT)')
    views = []; meta = {}; src = 't'
    for v in range(6):
        if views and rnd.random() < 0.4:
            src = rnd.choice(views)
            items = [rnd.choice(['*', 'a', 'A', '1 AS "a:5"', '1 AS "a:6"', '1 AS "A:7"']) for _ in range(rnd.randint(1, 8))]
            sql = f'CREATE VIEW v{v} AS SELECT {", ".join(items)} FROM {src}'
        else:
            items = [rnd.choice(ITEMS) for _ in range(rnd.randint(1, 16))]; src = 't'
            sql = f'CREATE VIEW v{v} AS SELECT {", ".join(items)} FROM t'
        try:
            c.execute(sql)
            try:
                c.execute(f'SELECT * FROM v{v} LIMIT 0').fetchall()
            except sqlite3.Error:
                c.execute(f'DROP VIEW v{v}'); continue
            views.append(f"v{v}"); meta[f"v{v}"] = (src if sql.endswith(src) and src != 't' else 't', items)
        except sqlite3.Error as e:
            pass
    c.commit()
    # SQLite initial names are not exposed; derive them by our own rules is fragile -> use
    # SQLite's own names for views without draws and the column list of each select
    sq = {}; single = {}
    for v in views:
        s_, items = meta[v]
        for it in items:
            if it == '*': continue
            c.execute(f'CREATE TEMP VIEW tmp AS SELECT {it} FROM {s_}')
            single[(s_, it)] = [r[1] for r in c.execute('PRAGMA temp.table_xinfo("tmp")')]
            c.execute('DROP VIEW temp.tmp')
    for v in views:
        try:
            sq[v] = [r[1] for r in c.execute(f'PRAGMA table_xinfo("{v}")')]
        except sqlite3.Error:
            sq[v] = None
    c.close()
    fb = os.path.join(WORK, "fb.log")
    if os.path.exists(fb): os.remove(fb)
    env = dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=fb)
    p = subprocess.run([RUST, "out", "-t", "json", "sq://" + path], capture_output=True, env=env, cwd=WORK)
    if os.path.exists(fb) and os.path.getsize(fb):
        stats["declined"] += 1; print("DECLINED", path, open(fb).read()[:200]); continue
    if p.returncode != 0:
        print("ERR", path, p.stderr[:300]); stats["bad"] += 1; continue
    js = json.loads(p.stdout)
    rn = {t["name"]: [col["name"] for col in t.get("columns", [])] for t in js["tables"]}
    for v in views:
        stats["views"] += 1
        r = rn.get(v); s = sq[v]
        if r is None or s is None:
            print("MISSING", path, v); stats["bad"] += 1; continue
        # uniqueness
        if len({low(x) for x in r}) != len(r):
            print("COLLISION", path, v, r); stats["bad"] += 1
        drew = any(base_len(x) < len(x.encode()) and int(x.encode()[base_len(x)+1:] or b'0') > 1000 for x in s)
        s_, items = meta[v]
        init = []
        for it in items:
            if it == '*':
                init += (rn[s_] if s_ != 't' else ['a', 'b'])
            else:
                init += single[(s_, it)]
        bad = check(init, r)
        if bad:
            stats["bad"] += 1; print("ORACLE", path, v, init, r, bad)
        if drew:
            stats["draws"] += 1
            # names before the first column that differs must equal sqlite's; and the
            # rust list must be a possible SQLite output given the same initial names.
            # Initial names: same as sqlite where sqlite's column did not get renamed is unknown;
            # use the oracle on SQLite's column count with the initial names from the view text.
        else:
            if r != s:
                stats["sqlite_mismatch_nodraw"] += 1; print("NODRAW-MISMATCH", path, v, s, r)
    os.remove(path)
print(stats)
