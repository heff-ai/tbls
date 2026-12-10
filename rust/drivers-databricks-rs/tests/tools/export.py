#!/usr/bin/env python3
"""Copy the differential results into the crate's tests/fixtures (Go side = expected)."""
import json, os, shutil
FX = "/home/user/tbls/rust/drivers-databricks-rs/tests/fixtures"
cases = json.load(open('cases.json'))
extra = [{"name": "sample_tpch", "scenario": "scen/sample_tpch.json", "dsn": "databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=tpch_sf1&token=dapi123", "env": {}, "out": "out/sample_tpch1"},
         {"name": "sample_nested", "scenario": "scen/sample_nested.json", "dsn": "databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&token=dapi123", "env": {}, "out": "out/sample_nested"}]
if os.path.exists(FX): shutil.rmtree(FX)
n = 0
dsn = [{"name": f"dsn_{i:02d}", "scenario": "scen/dsn_stop.json", "dsn": u, "env": {}, "out": f"out/dsn/{i}"}
       for i, u in enumerate(json.load(open("dsn_urls.json")))]
for c in cases + extra + dsn:
    out = c.get("out", f"out/m_{c['name']}")
    d = os.path.join(FX, c['name']); os.makedirs(d)
    scen = json.load(open(c['scenario']))
    json.dump(scen, open(os.path.join(d, 'scenario.json'), 'w'), indent=1, ensure_ascii=False)
    g = json.load(open(os.path.join(out, 'go.json')))
    glog = json.load(open(os.path.join(out, 'go_log.json')))
    r = json.load(open(os.path.join(out, 'rust.json')))
    meta = {"dsn": c['dsn'], "env": c['env'], "unordered": bool(scen.get("unordered")),
            "expect_unsupported": (r.get("error") or "").startswith("UNSUPPORTED")}
    json.dump(meta, open(os.path.join(d, 'case.json'), 'w'), indent=1)
    json.dump(g, open(os.path.join(d, 'go.json'), 'w'), indent=1, ensure_ascii=False)
    json.dump(glog, open(os.path.join(d, 'go_requests.json'), 'w'), indent=1, ensure_ascii=False)
    n += 1
print(n, "fixtures")
