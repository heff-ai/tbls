#!/usr/bin/env python3
"""The config corpus cases on which Go panics (`"k": "panic"` in tests/fixtures/corpus.jsonl):
Go ./tbls vs the Rust front door through `tbls out -c case.yml -t json` (ADR-024).

Each case must give the same stdout, the same exit code (2) and the same first stderr line
(`panic: ...`); the Rust stderr must be that line only (Go's goroutine dump is dropped on
purpose). A Rust run that fell back to Go (RUST_ANYTHING_FALLBACK_LOG) counts as declined.

Usage: panic_corpus.py <scratch dir>
"""
import base64, collections, json, os, shutil, subprocess, sys

ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls"
RUST = os.environ.get("RUST_TBLS", f"{ROOT}/rust/app/target/debug/tbls")
CORPUS = f"{ROOT}/rust/config-rs/tests/fixtures/corpus.jsonl"


def run(binary, work):
    env = {"PATH": "/usr/bin:/bin", "HOME": work, "LANG": "C"}
    log = os.path.join(work, "fallback.log")
    if binary == RUST:
        env["RUST_ANYTHING_FALLBACK_LOG"] = log
    p = subprocess.run([binary, "out", "-c", "case.yml", "-t", "json"], cwd=work, env=env,
                       capture_output=True, timeout=60)
    fb = os.path.exists(log) and os.path.getsize(log) > 0
    if os.path.exists(log):
        os.remove(log)
    return p.stdout, p.stderr, p.returncode, fb


def main():
    work = sys.argv[1]
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    tally = collections.Counter()
    firsts = collections.Counter()
    for line in open(CORPUS):
        c = json.loads(line)
        if c.get("k") != "panic":
            continue
        with open(os.path.join(work, "case.yml"), "wb") as f:
            f.write(base64.b64decode(c["b64"]))
        g_out, g_err, g_code, _ = run(GO, work)
        r_out, r_err, r_code, fb = run(RUST, work)
        g_first = g_err.split(b"\n")[0]
        firsts[g_first.decode()] += 1
        if fb:
            tally["declined"] += 1
        elif (r_out, r_code, r_err) == (g_out, g_code, g_first + b"\n") and g_code == 2:
            tally["approved-deviation"] += 1
        else:
            tally["mismatched"] += 1
            print("MISMATCH", c["b64"], r_code, r_err[:200], g_first)
    tally["cases"] = sum(firsts.values())
    print(dict(firsts))
    print(json.dumps(dict(tally)))
    return 0 if tally["mismatched"] == 0 and tally["declined"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
