#!/usr/bin/env python3
"""End-to-end check of user templates: Go ./tbls vs the Rust front door on the same
command lines, each in a fresh copy of the work directory (stdout, stderr, exit code and
every file written must be equal). Usage: e2e.py BASE_DIR GO_BIN RUST_BIN OUT_DIR"""
import json, os, shutil, subprocess, sys

base, go_bin, rust_bin, out = sys.argv[1:5]
out = os.path.abspath(out)
os.makedirs(out, exist_ok=True)

cases = []
for cfg in ["c1.yml", "c2.yml", "c3.yml", "c4.yml", "c5.yml", "c6.yml", "c7.yml"]:
    for args in (["out", "-t", "md"], ["out", "-t", "md", "--table", "posts"],
                 ["out", "-t", "dot"], ["out", "-t", "dot", "--table", "posts"],
                 ["out", "-t", "plantuml"], ["out", "-t", "plantuml", "--table", "users"],
                 ["out", "-t", "mermaid"], ["out", "-t", "mermaid", "--table", "comments"],
                 ["doc"], ["doc", "--force"]):
        cases.append([args + ["-c", cfg]])
    cases.append([["doc", "-c", cfg], ["diff", "-c", cfg]])
for v in (["out", "-t", "md", "--viewpoint", "blog"], ["out", "-t", "dot", "--viewpoint", "blog"],
          ["out", "-t", "md", "--viewpoint", "blog", "--table", "posts"]):
    cases.append([v + ["-c", "c2.yml"]])
    cases.append([v + ["-c", "c7.yml"]])


def snapshot(d):
    files = {}
    for root, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, d)
            if rel == "fallback.log":
                continue
            with open(p, "rb") as fh:
                files[rel] = fh.read().decode("utf-8", "replace")
    return files


def run(binary, steps, tag, i):
    d = os.path.join(out, f"{tag}{i}")
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(base, d)
    res = []
    env = dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=os.path.join(d, "fallback.log"))
    for args in steps:
        p = subprocess.run([binary] + args, cwd=d, capture_output=True, env=env, timeout=120)
        res.append((p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")))
    fb = ""
    if os.path.exists(os.path.join(d, "fallback.log")):
        fb = open(os.path.join(d, "fallback.log")).read()
    return res, snapshot(d), fb


import re


def norm(res):
    # A Go panic trace carries goroutine addresses that differ from run to run.
    return [(c, o, re.sub(r"0x[0-9a-f]+", "0x?", e) if "goroutine" in e else e) for c, o, e in res]


identical = mismatched = fallbacks = 0
report = []
for i, steps in enumerate(cases):
    g = run(go_bin, steps, "go", i)
    r = run(rust_bin, steps, "rs", i)
    same = norm(g[0]) == norm(r[0]) and g[1] == r[1]
    fell_back = bool(r[2].strip())
    fallbacks += fell_back
    if same:
        identical += 1
    else:
        mismatched += 1
    report.append({"steps": steps, "same": same, "fallback": r[2].strip()[:300],
                   "go": g[0], "rust": r[0] if not same else None})
    shutil.rmtree(os.path.join(out, f"go{i}"), ignore_errors=True)
    shutil.rmtree(os.path.join(out, f"rs{i}"), ignore_errors=True)

for r in report:
    flag = "OK  " if r["same"] else "DIFF"
    print(flag, "FALLBACK" if r["fallback"] else "rust    ", " ; ".join(" ".join(s) for s in r["steps"]),
          ("| " + r["fallback"].replace("\n", " ")[:160]) if r["fallback"] else "")
    if not r["same"]:
        print("   go:  ", json.dumps(r["go"])[:1500])
        print("   rust:", json.dumps(r["rust"])[:1500])
print(f"cases {len(cases)}: identical {identical}, mismatched {mismatched}, rust fell back on {fallbacks}")
