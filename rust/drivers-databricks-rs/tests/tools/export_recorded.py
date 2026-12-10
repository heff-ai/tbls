#!/usr/bin/env python3
import json, os, shutil, hashlib
FX = "/home/user/tbls/rust/drivers-databricks-rs/tests/recorded"
if os.path.exists(FX): shutil.rmtree(FX)
os.makedirs(FX)
for s in json.load(open("out/recorded/summary.json")):
    n = s["name"]
    res = json.load(open(f"out/recorded/{n}.result.json"))
    g, r = res["go"], res["rust"]
    masked = []
    for gr, rr in zip(g.get("rows") or [], r.get("rows") or []):
        masked.append([("<UNSUPPORTED>" if rc == "<UNSUPPORTED>" else gc) for gc, rc in zip(gr, rr)])
    d = os.path.join(FX, n); os.makedirs(d)
    shutil.copy(f"out/recorded/{n}.scen.json", os.path.join(d, "scenario.json"))
    exp = {"error": g.get("error"), "requests": res["go_log"], "go_rows": len(g.get("rows") or []),
           "unsupported_cells": s["unsupported"]}
    if len(masked) > 50:
        exp["rows_sha256"] = hashlib.sha256(json.dumps(masked, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        exp["first_rows"] = masked[:20]
    else:
        exp["rows"] = masked
    json.dump(exp, open(os.path.join(d, "expected.json"), "w"), indent=1, ensure_ascii=False)
print("ok")
