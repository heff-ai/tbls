"""W12 core-outputs pre-lift sweep: generic differential harness, Go ./tbls vs the Rust front
door (TBLS_RUST_NO_FALLBACK=1). Each case runs in a fresh work directory holding a copy of the
recorded testdb.sqlite3 (never testdata/); stdout, stderr, exit code and every file left are
compared (image/xlsx bytes only for presence: ADR-013/028). Normalized: Go's goroutine dump
after a panic/fatal error (ADR-024), lint.unrelatedTable order (ADR-026), Go pointer values.

Environment: TBLS_GO (default ./tbls), TBLS_RS (default rust/app/target/debug/tbls), W12_WORK
(scratch directory, required). Run: W12_WORK=<scratch> python3 -I s1.py (s1..s9)."""
import os, re, shutil, subprocess, sys, json, hashlib
REPO = "/home/user/tbls"
GO = os.environ.get("TBLS_GO", os.path.join(REPO, "tbls"))
RS = os.environ.get("TBLS_RS", os.path.join(REPO, "rust/app/target/debug/tbls"))
DB = os.path.join(REPO, "rust/app-cases/files/testdata/testdb.sqlite3")
WORK = os.environ["W12_WORK"]
TIME = re.compile(rb"time=\d{4}-\d\d-\d\dT[0-9:.]+(Z|[+-]\d\d:\d\d)")
IMG = (b".png", b".jpg", b".svg", b".xlsx")

def snapshot(d):
    out = {}
    for root, dirs, files in os.walk(d.encode()):
        for n in dirs + files:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d.encode())
            if rel.startswith(b"home/.cache"):
                continue
            st = os.lstat(p)
            data = b""
            if os.path.isfile(p) and not os.path.islink(p):
                with open(p, "rb") as f:
                    data = f.read()
                if n.endswith(IMG):
                    data = b"<img %d>" % (len(data) > 0)
            out[rel] = (oct(st.st_mode & 0o7777), data)
    return out

def prepare(d, files, extra):
    if os.path.exists(d):
        shutil.rmtree(d)
    os.makedirs(os.path.join(d, "home"))
    shutil.copy(DB, os.path.join(d, "testdb.sqlite3"))
    for name, content in (files or {}).items():
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if isinstance(content, str):
            content = content.replace("@D", d).encode()
        with open(p, "wb") as f:
            f.write(content)
    if extra:
        extra(d)

def run1(bin_, name, args, files, env, extra, stdin, which):
    d = os.path.join(WORK, name.replace("/", "_"))
    prepare(d, files, extra)
    e = {"PATH": "/usr/bin:/bin", "TZ": "UTC", "HOME": os.path.join(d, "home")}
    for k, v in (env or {}).items():
        e[k] = v.replace("@D", d) if isinstance(v, str) else v
    if which == "rs":
        e["TBLS_RUST_NO_FALLBACK"] = "1"
    a = [x.replace("@D", d) for x in args]
    try:
        p = subprocess.run([bin_] + a, cwd=d, env=e, capture_output=True, timeout=180,
                           input=stdin)
        res = (p.returncode, p.stdout.replace(d.encode(), b"@D"),
               TIME.sub(b"time=T", p.stderr.replace(d.encode(), b"@D")), snapshot(d))
    except subprocess.TimeoutExpired:
        res = ("timeout", b"", b"", {})
    shutil.rmtree(d, ignore_errors=True)
    return res

def crashnorm(err):
    """ADR-024: Go's goroutine dump / runtime stack after a panic or fatal error is not reproduced."""
    if b"fatal error: stack overflow" in err:
        keep = [l for l in err.split(b"\n") if l.startswith(b"runtime: goroutine stack exceeds") or l == b"fatal error: stack overflow"]
        i = err.find(b"runtime: goroutine stack exceeds")
        return err[:i] + b"\n".join(keep) + b"\n"
    i = err.find(b"\n\ngoroutine ")
    if i >= 0 and b"panic: " in err[:i]:
        return err[:i] + b"\n"
    return err

PTR = re.compile(rb"\(0x[0-9a-f]+\)")
UNREL = re.compile(rb"(unrelated \(isolated\) table exists\. \[)([^\]]*)\]")
RESULTS = []
def case(name, args, files=None, env=None, extra=None, stdin=None, norm=None):
    g = run1(GO, name, args, files, env, extra, stdin, "go")
    r = run1(RS, name, args, files, env, extra, stdin, "rs")
    g = (g[0], g[1], crashnorm(g[2]), g[3])
    # D8 (ADR-026): lint.unrelatedTable lists tables in a fixed order where Go's map order is random.
    def unrel(x):
        return (x[0], UNREL.sub(lambda m: m.group(1) + b" ".join(sorted(m.group(2).split(b" "))) + b"]", x[1]), x[2], x[3])
    g, r = unrel(g), unrel(r)
    g = (g[0], PTR.sub(b'(0xPTR)', g[1]), PTR.sub(b'(0xPTR)', g[2]), g[3]); r = (r[0], PTR.sub(b'(0xPTR)', r[1]), PTR.sub(b'(0xPTR)', r[2]), r[3])
    if norm:
        g, r = norm(g), norm(r)
    ok = g == r
    internal = b"internal error" in r[2]
    RESULTS.append((name, ok, internal))
    print(f'{name}: go-exit={g[0]} {"same" if ok else "DIFF"}')
    if not ok:
        print(f"MISMATCH {name}: args={args}")
        for i, lab in enumerate(["exit", "stdout", "stderr"]):
            if g[i] != r[i]:
                gi, ri = g[i], r[i]
                if isinstance(gi, bytes):
                    gi, ri = gi[:1500], ri[:1500]
                print(f"  {lab}: go={gi!r}\n        rs={ri!r}")
        if g[3] != r[3]:
            ks = set(g[3]) | set(r[3])
            for k in sorted(ks):
                if g[3].get(k) != r[3].get(k):
                    gv, rv = g[3].get(k), r[3].get(k)
                    print(f"  file {k!r}: go={str(gv)[:600]}\n            rs={str(rv)[:600]}")
    sys.stdout.flush()
    return ok

def summary():
    n = len(RESULTS); same = sum(1 for r in RESULTS if r[1])
    print(f"cases {n} identical {same} mismatched {n-same} internal-errors {sum(1 for r in RESULTS if r[2])}")
