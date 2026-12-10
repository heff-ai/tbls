#!/usr/bin/env python3
import json, subprocess
urls = json.load(open("dsn_urls.json"))
res = []
for i, u in enumerate(urls):
    p = subprocess.run(["python3", "run.py", "scen/dsn_stop.json", u, "-", f"out/dsn/{i}"], capture_output=True, text=True)
    r = json.loads(p.stdout.strip().splitlines()[-1]); r["url"] = u; res.append(r)
    ok = r["out"] and r["log"]
    unsup = (r.get("rust_err") or "").startswith("UNSUPPORTED")
    print("OK  " if ok else ("UNS " if unsup else "DIFF"), i, u, "|", (r.get("go_err") or "")[:150], "|", (r.get("rust_err") or "")[:150] if not ok else "", flush=True)
json.dump(res, open("out/dsn_summary.json", "w"), indent=1)
