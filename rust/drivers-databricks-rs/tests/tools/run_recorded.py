#!/usr/bin/env python3
"""Recorded real-server results (databricks-sql-go testdata) served by the mock; Go and Rust
scan every cell into sql.NullString. Cells Rust marks <UNSUPPORTED> are counted, the rest
must be equal."""
import json, os, subprocess, time, sys
CRATE = "/home/user/tbls/rust/drivers-databricks-rs"
MOCK = CRATE + "/target/debug/examples/mockserver"
DSN = "token:dapi123@dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc"
FF = {"status": 200, "body": {"flags": []}}
names = ["arrays_native","maps_native","structs_native","nullsInComplexTypes","issue147","all_types_native_complex","all_types_arrow_schema","all_types_with_schema_native","queryVExec","all_types","zeroRows","multi"]
os.makedirs("out/recorded", exist_ok=True)
summary = []
for n in names:
    scen = {"feature_flags": FF, "queries": [{"match": "SELECT", "raw_exec": open(f"recorded/{n}.exec.hex").read().strip()}]}
    if n == "multi":
        scen["raw_fetch"] = [open(f"recorded/multi.fetch{i}.hex").read().strip() for i in (1, 2)]
    sf = f"out/recorded/{n}.scen.json"; json.dump(scen, open(sf, "w"))
    res = {}
    for side in ("go", "rust"):
        log = f"out/recorded/{n}.{side}.log.json"
        m = subprocess.Popen([MOCK, sf, log], stdout=subprocess.PIPE, text=True)
        addr = m.stdout.readline().strip()
        try:
            if side == "go":
                p = subprocess.run(["./probe", addr, DSN, "rows", "SELECT * FROM t"], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "HOME": "/tmp"}, timeout=300)
            else:
                p = subprocess.run([CRATE + "/target/debug/examples/rustprobe", addr, "rows", DSN, "SELECT * FROM t"], capture_output=True, text=True, timeout=300)
            time.sleep(0.2)
        finally:
            m.kill(); m.wait()
        try: res[side] = json.loads(p.stdout)
        except Exception: res[side] = {"crash": p.stdout[-300:] + p.stderr[-1500:]}
        res[side + "_log"] = json.load(open(log)) if os.path.exists(log) else []
    g, r = res["go"], res["rust"]
    json.dump(res, open(f"out/recorded/{n}.result.json", "w"), indent=1)
    cells = same = unsup = diff = 0
    for gr, rr in zip(g.get("rows") or [], r.get("rows") or []):
        for gc, rc in zip(gr, rr):
            cells += 1
            if rc == "<UNSUPPORTED>": unsup += 1
            elif gc == rc: same += 1
            else: diff += 1
    rows_ok = len(g.get("rows") or []) == len(r.get("rows") or [])
    err_ok = g.get("error") == r.get("error") or (r.get("error") or "").startswith("unsupported")
    log_ok = res["go_log"] == res["rust_log"]
    s = {"name": n, "rows": [len(g.get("rows") or []), len(r.get("rows") or [])], "cells": cells, "same": same, "unsupported": unsup, "diff": diff, "err": [g.get("error"), r.get("error")], "log_same": log_ok}
    summary.append(s); print(json.dumps(s)[:500], flush=True)
json.dump(summary, open("out/recorded/summary.json", "w"), indent=1)
