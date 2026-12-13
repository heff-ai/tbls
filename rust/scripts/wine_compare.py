#!/usr/bin/env python3
"""Compare Go's Windows tbls.exe with the Rust x86_64-pc-windows-gnu tbls.exe under Wine.

Usage: wine_compare.py GO_EXE RUST_EXE SCRATCH_DIR [--wine /usr/lib/wine/wine64]

Each case runs both binaries in a fresh copy of a small work directory (testdb.sqlite3,
testdb.json, a config) with the same environment, then compares stdout, stderr, the exit
code and the files written (sha256). WINEPREFIX must be set to a prefix that `wineboot -u`
has initialised (see rust/HANDOFF.md: Ubuntu's wine 9.0 aborts with `free(): invalid
pointer` while /run/user/<uid> is missing).
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

CONFIG = """\
dsn: sq://./testdb.sqlite3
docPath: doc
lint:
  requireTableComment:
    enabled: true
  requireColumnComment:
    enabled: true
    exclude:
      - id
er:
  format: svg
"""

CASES = [
    ("version", ["version"]),
    ("root-help", ["--help"]),
    ("help-doc", ["help", "doc"]),
    ("root-no-args", []),
    ("completion-bash", ["completion", "bash"]),
    ("completion-powershell", ["completion", "powershell"]),
    ("completion-out", ["completion", "zsh", "-o", "zsh.out"]),
    ("out-json-sq", ["out", "sq://./testdb.sqlite3", "-t", "json"]),
    ("out-yaml-sq", ["out", "sq://./testdb.sqlite3", "-t", "yaml"]),
    ("out-md-sq", ["out", "sq://./testdb.sqlite3", "-t", "md"]),
    ("out-dot-sq", ["out", "sq://./testdb.sqlite3", "-t", "dot"]),
    ("out-puml-sq", ["out", "sq://./testdb.sqlite3", "-t", "plantuml"]),
    ("out-mermaid-sq", ["out", "sq://./testdb.sqlite3", "-t", "mermaid"]),
    ("out-config-sq", ["out", "sq://./testdb.sqlite3", "-t", "config"]),
    ("out-json-json", ["out", "json://testdb.json", "-t", "json"]),
    ("out-md-json-table", ["out", "json://testdb.json", "-t", "md", "--table", "posts"]),
    ("out-o-file", ["out", "sq://./testdb.sqlite3", "-t", "yaml", "-o", "o.yml"]),
    ("out-xlsx", ["out", "sq://./testdb.sqlite3", "-t", "xlsx", "-o", "o.xlsx"]),
    ("ls-sq", ["ls", "sq://./testdb.sqlite3"]),
    ("ls-json-long", ["ls", "json://testdb.json", "-l"]),
    ("doc-without-er", ["doc", "sq://./testdb.sqlite3", "d1", "--without-er"]),
    ("doc-svg", ["doc", "sq://./testdb.sqlite3", "d2", "--er-format", "svg"]),
    ("doc-config", ["doc", "-c", "tbls.yml"]),
    ("doc-png", ["doc", "json://testdb.json", "d3", "--er-format", "png", "-t", "posts"]),
    ("lint-config", ["lint", "-c", "tbls.yml"]),
    ("lint-json", ["lint", "json://testdb.json"]),
    ("diff-none", ["diff", "-c", "tbls.yml"]),
    ("coverage", ["coverage", "-c", "tbls.yml"]),
    ("coverage-json", ["coverage", "sq://./testdb.sqlite3", "--format", "json"]),
    ("err-unknown-command", ["nosuch"]),
    ("err-unknown-flag", ["out", "--nosuch"]),
    ("err-missing-sqlite-dir", ["out", "sq://nodir/x.db", "-t", "json"]),
    ("err-missing-json", ["out", "json://missing.json"]),
    ("err-bad-dsn", ["out", "foo://bar"]),
    ("err-bad-format", ["out", "sq://./testdb.sqlite3", "-t", "nosuch"]),
    ("err-missing-config", ["doc", "-c", "nosuch.yml"]),
    ("err-dsn-opaque", ["out", "sq:testdb.sqlite3"]),
    ("err-dsn-refused", ["out", "pg://u:p@127.0.0.1:1/db?sslmode=disable"]),
]

# Several commands in one work directory (the last one is compared).
SEQUENCES = [
    ("diff-docpath-is-file", [["out", "sq://./testdb.sqlite3", "-t", "json", "-o", "doc"],
                              ["diff", "-c", "tbls.yml"]]),
    ("doc-then-diff", [["doc", "-c", "tbls.yml"], ["diff", "-c", "tbls.yml"]]),
    ("doc-then-force", [["doc", "-c", "tbls.yml"], ["doc", "-c", "tbls.yml"]]),
]


def setup(work):
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    shutil.copy(os.path.join(REPO, "rust/app-cases/files/testdata/testdb.sqlite3"), work)
    shutil.copy(os.path.join(REPO, "testdata/testdb.json"), work)
    with open(os.path.join(work, "tbls.yml"), "w") as f:
        f.write(CONFIG)


def snapshot(work):
    out = {}
    for dp, _, fn in os.walk(work):
        for f in fn:
            p = os.path.join(dp, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, work)] = hashlib.sha256(fh.read()).hexdigest()[:16]
    return out


def run(wine, exe, work, args):
    env = dict(os.environ, WINEDEBUG="-all", TZ="UTC", LANG="C")
    for k in ("TBLS_DSN", "TBLS_CONFIG_PATH", "DEBUG"):
        env.pop(k, None)
    p = subprocess.run([wine, exe] + args, cwd=work, env=env, capture_output=True, timeout=300)
    # Wine prints the Windows console's CRLF as is; keep bytes exact.
    return p.stdout, p.stderr, p.returncode


def one(wine, exe, work, steps):
    setup(work)
    before = snapshot(work)
    res = None
    for s in steps:
        res = run(wine, exe, work, s)
    after = snapshot(work)
    files = {k: v for k, v in after.items() if before.get(k) != v}
    return res, files


def main():
    go, rs, scratch = sys.argv[1:4]
    wine = "/usr/lib/wine/wine64"
    if "--wine" in sys.argv:
        wine = sys.argv[sys.argv.index("--wine") + 1]
    rows = []
    for name, steps in [(n, [a]) for n, a in CASES] + SEQUENCES:
        # The same work directory for both, so absolute paths in messages are the same.
        work = os.path.join(scratch, "work")
        (go_out, go_err, go_code), go_files = one(wine, go, work, steps)
        (rs_out, rs_err, rs_code), rs_files = one(wine, rs, work, steps)
        diffs = []
        if go_code != rs_code:
            diffs.append(f"exit {go_code} vs {rs_code}")
        if go_out != rs_out:
            diffs.append("stdout")
        if go_err != rs_err:
            diffs.append("stderr")
        if go_files != rs_files:
            only = sorted(set(go_files) ^ set(rs_files))
            changed = sorted(k for k in set(go_files) & set(rs_files) if go_files[k] != rs_files[k])
            diffs.append(f"files (only one side: {only[:5]}, differ: {changed[:8]})")
        rows.append({
            "case": name, "args": steps[-1], "same": not diffs, "diffs": diffs,
            "go": {"code": go_code, "stdout": go_out.decode("utf-8", "replace")[:4000],
                   "stderr": go_err.decode("utf-8", "replace")[:2000]},
            "rs": {"code": rs_code, "stdout": rs_out.decode("utf-8", "replace")[:4000],
                   "stderr": rs_err.decode("utf-8", "replace")[:2000]},
            "files_go": go_files, "files_rs": rs_files,
        })
        print(f"{'SAME' if not diffs else 'DIFF'}  {name}  {'; '.join(diffs)}", flush=True)
    with open(os.path.join(scratch, "wine_compare.json"), "w") as f:
        json.dump(rows, f, indent=1)
    same = sum(r["same"] for r in rows)
    print(f"{same}/{len(rows)} identical")


if __name__ == "__main__":
    main()
