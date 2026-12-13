import os, subprocess, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import GO, RS, WORK
DB="/home/user/tbls/rust/app-cases/files/testdata/testdb.sqlite3"
W=os.path.join(WORK, "b8").encode()
res=[0,0]
def run(b, args, env):
    if os.path.exists(W): shutil.rmtree(W)
    os.makedirs(W + b"/home"); shutil.copy(DB, W + b"/testdb.sqlite3"); os.makedirs(W + b"/t\xff")
    e = {b"PATH": b"/usr/bin:/bin", b"HOME": W + b"/home", b"TZ": b"UTC"}
    e.update(env)
    if b == RS: e[b"TBLS_RUST_NO_FALLBACK"] = b"1"
    p = subprocess.run([b] + args, cwd=W, env=e, capture_output=True)
    files = sorted(os.listdir(W))
    return p.returncode, p.stdout, p.stderr, files
def case(n, args, env):
    g = run(GO, args, env); r = run(RS, args, env)
    if n.startswith("xlsx"):  # ADR-028 workbook bytes
        g = (g[0], len(g[1]) > 0, g[2], g[3]); r = (r[0], len(r[1]) > 0, r[2], r[3])
    res[0]+=1; res[1]+= g==r
    print(n, "same" if g==r else f"DIFF\n go={g!r:.600}\n rs={r!r:.600}")
SQ=b"sq://" + W + b"/testdb.sqlite3"
case("xlsx-tmpdir-bytes", [b"out", b"-t", b"xlsx", b"-o", b"a.xlsx", SQ], {b"TMPDIR": W + b"/t\xff"})
case("xlsx-tmpdir-bytes-missing", [b"out", b"-t", b"xlsx", b"-o", b"a.xlsx", SQ], {b"TMPDIR": W + b"/nope\xfe"})
case("xlsx-tmpdir-bytes-stdout", [b"out", b"-t", b"xlsx", SQ], {b"TMPDIR": W + b"/t\xff"})
case("when-env-bytes", [b"ls", b"--dsn", SQ, b"--when", b"env.X == 'a\\xffb' || true"], {b"X": b"a\xffb"})
case("docpath-env-bytes", [b"doc", SQ], {b"TBLS_DOC_PATH": b"d\xfe"})
case("dsn-env-json-bytes", [b"ls"], {b"TBLS_DSN": b"json://n\xff.json"})
case("cfg-name-bytes", [b"out", b"-t", b"config", SQ], {})
case("home-bytes", [b"ls", b"--dsn", SQ], {b"HOME": b"/nonexist\xff"})
print("cases", res[0], "identical", res[1])
