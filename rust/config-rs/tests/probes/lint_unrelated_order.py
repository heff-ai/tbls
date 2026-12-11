#!/usr/bin/env python3
"""D8 (ADR-026): the lint cases Go answers in random map order (`unrelatedTable` with two or
more tables; `"unsupported": true` in tests/fixtures/lint/cases.json). Runs Go ./tbls lint
RUNS times per case (config + `dsn: json://<schema>`) and records every distinct answer
(stdout, exit code) in tests/fixtures/lint/unrelated_order.json; `tests/lint.rs` then checks
that the port's answer is one of them. With --rust, also runs the Rust front door and checks
its answer is among Go's (a fallback counts as declined).

Usage: lint_unrelated_order.py <scratch dir> [--runs N] [--rust]
"""
import json, os, shutil, subprocess, sys

ROOT = "/home/user/tbls"
CRATE = f"{ROOT}/rust/config-rs"
GO = f"{ROOT}/tbls"
RUST = os.environ.get("RUST_TBLS", f"{ROOT}/rust/app/target/debug/tbls")


def run(binary, work, cfg):
    env = {"PATH": "/usr/bin:/bin", "HOME": work, "LANG": "C"}
    log = os.path.join(work, "fallback.log")
    if binary == RUST:
        env["RUST_ANYTHING_FALLBACK_LOG"] = log
    p = subprocess.run([binary, "lint", "-c", cfg], cwd=work, env=env, capture_output=True,
                       timeout=60)
    fb = os.path.exists(log) and os.path.getsize(log) > 0
    if os.path.exists(log):
        os.remove(log)
    return p.stdout.decode(), p.stderr.decode(), p.returncode, fb


def main():
    work = sys.argv[1]
    runs = int(sys.argv[sys.argv.index("--runs") + 1]) if "--runs" in sys.argv else 40
    rust = "--rust" in sys.argv
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    cases = json.load(open(f"{CRATE}/tests/fixtures/lint/cases.json"))
    fixture = f"{CRATE}/tests/fixtures/lint/unrelated_order.json"
    # Answers recorded before (some only found by a longer search) are kept: the union is
    # written back.
    old = json.load(open(fixture))["cases"] if os.path.exists(fixture) else {}
    out = {}
    tally = {"cases": 0, "go-varies": 0, "rust-among-go": 0, "declined": 0, "mismatched": 0}
    for c in cases:
        if not c.get("unsupported"):
            continue
        tally["cases"] += 1
        schema = f"{CRATE}/tests/fixtures/{c['schema']}"
        cfg = os.path.join(work, "c.yml")
        with open(cfg, "w") as f:
            f.write(c["yaml"].rstrip("\n") + f"\ndsn: json://{schema}\n")
        seen = {}
        for _ in range(runs):
            o, e, code, _ = run(GO, work, cfg)
            seen[(o, e, code)] = 1
        if len(seen) > 1:
            tally["go-varies"] += 1
        for g in old.get(c["id"], []):
            seen.setdefault((g["stdout"], g["stderr"], g["code"]), g.get("searched", 1))
        out[c["id"]] = [
            dict({"stdout": o, "stderr": e, "code": code}, **({"searched": v} if isinstance(v, str) else {}))
            for (o, e, code), v in seen.items()
        ]
        if rust:
            o, e, code, fb = run(RUST, work, cfg)
            if fb:
                tally["declined"] += 1
            elif (o, e, code) in seen:
                tally["rust-among-go"] += 1
            else:
                tally["mismatched"] += 1
                print("MISMATCH", c["id"], repr(o[:300]))
    with open(fixture, "w") as f:
        json.dump({"runs": runs, "cases": out}, f, indent=1, sort_keys=True)
    print(json.dumps(tally))
    return 0 if tally["mismatched"] == 0 and tally["declined"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
