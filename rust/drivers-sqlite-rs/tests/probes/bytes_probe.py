"""D3 (ADR-018) byte-level differential probe: databases whose text is not valid UTF-8, Go
`./tbls` vs the Rust front door, for every output format and `doc`/`diff`.

Databases: `bytes_dbs.py` (invalid bytes in every kind of name, type, default, index, view,
trigger and foreign key; UTF-16le/be databases with lone surrogates, U+FFFE, odd lengths) and
every database of the given corpora directories whose Go `out -t json` holds U+FFFD or bytes
that are not UTF-8 (the mutated corpora of sqlite-catalog).

Per database and command: stdout, stderr and exit code must be identical, and for `doc` every
file written (names and bytes); `out -t xlsx` compares the workbook's parts except the
timestamps and ids that differ between Go runs (D15). A Rust run that falls back to Go
(`RUST_ANYTHING_FALLBACK_LOG`) counts as declined.

usage: python3 -I bytes_probe.py --go ./tbls --rust <front door> --work <scratch dir>
           [--corpus DIR ...] [--limit N]
"""

import argparse
import io
import os
import re
import shutil
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))

COMMANDS = [
    ["out", "-t", "json"],
    ["out", "-t", "json", "--sort"],
    ["out", "-t", "yaml"],
    ["out", "-t", "md"],
    ["out", "-t", "dot"],
    ["out", "-t", "plantuml"],
    ["out", "-t", "mermaid"],
    ["out", "-t", "config"],
    ["out", "-t", "xlsx"],
    ["out", "-t", "svg"],
    ["doc", "--without-er", "-f"],
    ["doc", "--without-er", "-f", "--adjust-table"],
    ["doc", "-f", "-c", "{cfg}"],
    ["diff"],
    ["ls", "--dsn"],
    ["ls", "-l", "--dsn"],
    ["lint"],
    ["coverage", "--dsn"],
]


def tree(d):
    out = {}
    if not os.path.isdir(d):
        return out
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            out[os.path.relpath(p, d).encode("utf-8", "surrogateescape")] = open(p, "rb").read()
    return out


def xlsx_parts(b):
    try:
        z = zipfile.ZipFile(io.BytesIO(b))
    except zipfile.BadZipFile:
        return b
    parts = {}
    for n in sorted(z.namelist()):
        if n.startswith("docProps/"):
            continue
        # Relationship ids come from the clock and a random number in Go (D15).
        parts[n] = re.sub(rb'rId[0-9]{10,}[a-z0-9]+', b"rId*", z.read(n))
    return parts


def run(binary, args, cwd, env):
    p = subprocess.run([binary] + args, capture_output=True, cwd=cwd, env=env, timeout=300)
    return p.returncode, p.stdout, p.stderr


def one(a, db, cmd, work, stats, fb):
    name = os.path.basename(db)
    dsn = "sq://" + db
    results = []
    for who, binary in (("go", a.go), ("rust", a.rust)):
        cwd = os.path.join(work, "run")
        shutil.rmtree(cwd, ignore_errors=True)
        os.makedirs(cwd)
        with open(os.path.join(cwd, "er.yml"), "w") as f:
            f.write("er:\n  format: mermaid\n")
        args = [x.replace("{cfg}", os.path.join(cwd, "er.yml")) for x in cmd]
        if cmd[0] == "doc":
            args = args + [dsn, os.path.join(cwd, "docs")]
        elif cmd[0] == "diff":
            # a doc directory written by Go, one file changed
            if who == "go":
                run(a.go, ["doc", "--without-er", "-f", dsn, os.path.join(work, "diffdocs")], cwd, dict(os.environ))
                rd = os.path.join(work, "diffdocs", "README.md")
                if os.path.exists(rd):
                    with open(rd, "ab") as f:
                        f.write(b"\nextra \xff line\n")
            args = ["diff", "--without-er" if False else "--sort", dsn, os.path.join(work, "diffdocs")]
        else:
            args = args + [dsn]
        env = dict(os.environ)
        if who == "rust":
            env["RUST_ANYTHING_FALLBACK_LOG"] = fb
            if os.path.exists(fb):
                os.remove(fb)
        code, out, err = run(binary, args, cwd, env)
        out = out.replace(cwd.encode(), b"{cwd}")
        err = err.replace(cwd.encode(), b"{cwd}")
        if cmd[:3] == ["out", "-t", "xlsx"]:
            out = xlsx_parts(out)
        files = tree(os.path.join(cwd, "docs"))
        results.append((code, out, err, files))
    declined = os.path.exists(fb) and os.path.getsize(fb) > 0
    key = " ".join(cmd)
    st = stats.setdefault(key, {"identical": 0, "declined": 0, "mismatched": 0})
    if declined:
        st["declined"] += 1
    elif results[0] == results[1]:
        st["identical"] += 1
    else:
        st["mismatched"] += 1
        g, r = results
        what = [w for w, i in (("exit", 0), ("stdout", 1), ("stderr", 2), ("files", 3)) if g[i] != r[i]]
        print(f"MISMATCH {name} [{key}] {what} go={g[0]} rust={r[0]}")
        if a.verbose:
            print("  go  :", repr(g[1])[:300], repr(g[2])[:200])
            print("  rust:", repr(r[1])[:300], repr(r[2])[:200])


def has_bytes(b):
    if b"\xef\xbf\xbd" in b:
        return True
    try:
        b.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--corpus", action="append", default=[])
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    dbdir = os.path.join(a.work, "dbs")
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "bytes_dbs.py"), dbdir], check=True)
    dbs = [os.path.join(dbdir, f) for f in sorted(os.listdir(dbdir)) if f.endswith(".db")]
    for c in a.corpus:
        picked = 0
        for f in sorted(os.listdir(c)):
            if not f.endswith(".db"):
                continue
            src = os.path.join(c, f)
            dst_dir = os.path.join(a.work, "corpus", os.path.basename(c.rstrip("/")))
            os.makedirs(dst_dir, exist_ok=True)
            dst = os.path.join(dst_dir, f)
            for side in ("", "-journal", "-wal"):
                if os.path.exists(src + side):
                    shutil.copyfile(src + side, dst + side)
            code, out, err = run(a.go, ["out", "-t", "json", "sq://" + dst], dst_dir, dict(os.environ))
            # Go rolled a journal back or checkpointed: copy again for the comparison runs.
            for side in ("", "-journal", "-wal"):
                if os.path.exists(src + side):
                    shutil.copyfile(src + side, dst + side)
            if has_bytes(out) or has_bytes(err):
                dbs.append(dst)
                picked += 1
                if a.limit and picked >= a.limit:
                    break
    fb = os.path.join(a.work, "fallback.log")
    stats = {}
    for db in dbs:
        for cmd in COMMANDS:
            srcs = [db + s for s in ("", "-journal", "-wal") if os.path.exists(db + s)]
            keep = {s: open(s, "rb").read() for s in srcs}
            one(a, db, cmd, a.work, stats, fb)
            for s, b in keep.items():
                open(s, "wb").write(b)
    tot = {"identical": 0, "declined": 0, "mismatched": 0}
    print(f"{len(dbs)} databases")
    for k, v in stats.items():
        print(f"{k:45s} {v}")
        for x in tot:
            tot[x] += v[x]
    print("total", tot)
    sys.exit(1 if tot["mismatched"] else 0)


if __name__ == "__main__":
    main()
