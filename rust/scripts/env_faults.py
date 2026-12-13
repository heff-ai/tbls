#!/usr/bin/env python3
"""Environment-dependent failures that no app case can set up (obligation review C2, D13):
simulated or fault-injected, Go `./tbls` vs the Rust front door, comparing stdout, stderr,
exit code and the files written.

- os.Getwd failing (the working directory was removed): `doc` with ER images
  (output/gviz/gviz.go:105), `doc --without-er` (output/md/md.go:138), `diff` against a
  relative doc path (output/md/md.go:321).
- os.Open failing after os.Stat succeeded: `<docPath>/schema.json` is a unix socket
  (`open: no such device or address`, datasource/datasource.go:287).
- (*os.File).Close failing: strace injects EIO into close(2) of one file (`-P <path>` follows
  that file's descriptor): a table page (md.go:179), a viewpoint page (md.go:197), README.md
  (md.go:152-157, deferred), `out -o` (cmd/out.go:129-135), `completion -o`
  (cmd/completion.go:74-78). strace works on the static Go build and the Rust binary alike.

usage: python3 rust/scripts/env_faults.py [--go ./tbls] [--rust rust/app/target/debug/tbls]
needs: strace; runs in a scratch directory (never under testdata/ or sample/).
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
VIEWPOINTS = """viewpoints:
  - name: posts and users
    desc: a viewpoint
    tables:
      - posts
      - users
"""


def tree(d):
    out = {}
    for root, _dirs, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            try:
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, d)] = fh.read()
            except OSError as e:
                out[os.path.relpath(p, d)] = str(e).encode()
    return out


def run(binary, case, work):
    """One run in a fresh copy of the scratch inputs; returns everything compared."""
    d = tempfile.mkdtemp(prefix="run-", dir=work)
    shutil.copy(os.path.join(REPO, "testdata", "testdb.sqlite3"), os.path.join(d, "db.sqlite3"))
    with open(os.path.join(d, "vp.yml"), "w") as f:
        f.write(VIEWPOINTS)
    if case.get("socket"):
        os.makedirs(os.path.join(d, "sockdoc"))
        s = socket.socket(socket.AF_UNIX)
        s.bind(os.path.join(d, "sockdoc", "schema.json"))
        with open(os.path.join(d, "sock.yml"), "w") as f:
            f.write("docPath: sockdoc\n")
    args = [a.replace("{D}", d) for a in case["args"]]
    cwd = d
    if case.get("gone_cwd"):
        cwd = os.path.join(d, "gone")
        os.mkdir(cwd)
    cmd = [binary] + args
    if case.get("inject"):
        cmd = ["strace", "-f", "-qq", "-o", "/dev/null", "-P", os.path.join(d, case["inject"]),
               "-e", "trace=close", "-e", "inject=close:error=EIO"] + cmd
    if case.get("gone_cwd"):
        # Remove the directory once the process runs in it (the shell is already inside).
        cmd = ["sh", "-c", 'rmdir "$PWD" && exec "$@"', "sh"] + cmd
    env = dict(os.environ)
    env.pop("PWD", None)
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=120)
    files = tree(d)
    shutil.rmtree(d, ignore_errors=True)
    norm = lambda b: b.replace(d.encode(), b"{D}")
    return p.returncode, norm(p.stdout), norm(p.stderr), {k: norm(v) for k, v in files.items()}


CASES = [
    {"name": "getwd-doc-er", "gone_cwd": True, "args": ["doc", "sq://{D}/db.sqlite3", "rel", "--er-format=svg"]},
    {"name": "getwd-doc-md", "gone_cwd": True, "args": ["doc", "sq://{D}/db.sqlite3", "rel", "--without-er"]},
    {"name": "getwd-diff", "gone_cwd": True, "args": ["diff", "sq://{D}/db.sqlite3", "rel"]},
    {"name": "open-after-stat-socket", "socket": True, "args": ["out", "-c", "{D}/sock.yml", "-t", "json"]},
    {"name": "open-after-stat-socket-ls", "socket": True, "args": ["ls", "-c", "{D}/sock.yml"]},
    {"name": "close-table-page", "inject": "doc/users.md", "args": ["doc", "sq://{D}/db.sqlite3", "{D}/doc", "--without-er"]},
    {"name": "close-last-table-page", "inject": "doc/user_options.md", "args": ["doc", "sq://{D}/db.sqlite3", "{D}/doc", "--without-er"]},
    {"name": "close-viewpoint-page", "inject": "doc/viewpoint-0.md", "args": ["doc", "sq://{D}/db.sqlite3", "{D}/doc", "--without-er", "-c", "{D}/vp.yml"]},
    {"name": "close-readme", "inject": "doc/README.md", "args": ["doc", "sq://{D}/db.sqlite3", "{D}/doc", "--without-er"]},
    {"name": "close-out-file", "inject": "out.json", "args": ["out", "sq://{D}/db.sqlite3", "-t", "json", "-o", "{D}/out.json"]},
    {"name": "close-out-file-md", "inject": "out.md", "args": ["out", "sq://{D}/db.sqlite3", "-t", "md", "-o", "{D}/out.md"]},
    {"name": "close-completion-file", "inject": "c.bash", "args": ["completion", "bash", "-o", "{D}/c.bash"]},
    {"name": "no-fault-doc", "args": ["doc", "sq://{D}/db.sqlite3", "{D}/doc", "--without-er", "-c", "{D}/vp.yml"]},
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", default=os.path.join(REPO, "tbls"))
    ap.add_argument("--rust", default=os.path.join(REPO, "rust/app/target/debug/tbls"))
    a = ap.parse_args()
    if not shutil.which("strace"):
        sys.exit("strace is required")
    work = tempfile.mkdtemp(prefix="env-faults-")
    bad = 0
    for c in CASES:
        g = run(os.path.abspath(a.go), c, work)
        r = run(os.path.abspath(a.rust), c, work)
        ok = g == r
        bad += not ok
        print(("same " if ok else "DIFF ") + c["name"], "exit", g[0], "|", g[2].decode(errors="replace").strip()[:120])
        if not ok:
            for i, n in [(0, "exit"), (1, "stdout"), (2, "stderr")]:
                if g[i] != r[i]:
                    print(f"   {n}: go={g[i]!r:.300} rust={r[i]!r:.300}")
            if g[3] != r[3]:
                print("   files differ:", sorted(k for k in set(g[3]) | set(r[3]) if g[3].get(k) != r[3].get(k))[:10])
    shutil.rmtree(work, ignore_errors=True)
    print(f"{len(CASES) - bad}/{len(CASES)} identical")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
