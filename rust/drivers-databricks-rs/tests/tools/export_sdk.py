#!/usr/bin/env python3
"""Export the SDK/config/auth/retry/LZ4/bad-session differential cases (run_sdk.py output)
as replay fixtures: tests/fixtures/sdk_<name>/ with the Go result, requests and stderr.
Scratch paths become @FILES@ (tests/sdkfiles), the mock address @MOCK@."""
import json, os, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = "/home/user/tbls/rust/drivers-databricks-rs"
FX = os.path.join(CRATE, "tests/fixtures")
FILES = os.path.join(HERE, "files")
dst_files = os.path.join(CRATE, "tests/sdkfiles")
if os.path.exists(dst_files): shutil.rmtree(dst_files)
shutil.copytree(FILES, dst_files)
for d in os.listdir(FX):
    if d.startswith("sdk_"): shutil.rmtree(os.path.join(FX, d))
cases = {c["name"]: c for c in json.load(open(os.path.join(HERE, "cases.json")))}
n = 0
for r in json.load(open(os.path.join(HERE, "results.json"))):
    name = r["name"]
    if r["verdict"] == "declined":
        continue
    c = cases[name]; od = os.path.join(HERE, "out", name)
    sub = lambda s: s.replace(FILES, "@FILES@").replace(os.path.join(HERE, "home"), "@FILES@/home-unused")
    d = os.path.join(FX, "sdk_" + name); os.makedirs(d)
    shutil.copy(c["scenario"], os.path.join(d, "scenario.json"))
    env = {k: sub(v) for k, v in c["env"].items()}
    case = {"dsn": c["dsn"], "env": env, "unordered": "cloudfetch" in name, "expect_unsupported": False}
    if r["verdict"] == "DIFFERENT":
        # Go's random retry jitter decides the attempt count inside the 5-minute window.
        case["retry_jitter"] = True
    json.dump(case, open(os.path.join(d, "case.json"), "w"), indent=1)
    g = json.load(open(os.path.join(od, "go.json")))
    g = json.loads(sub(json.dumps(g)))
    json.dump(g, open(os.path.join(d, "go.json"), "w"), indent=1)
    shutil.copy(os.path.join(od, "go_requests.json"), os.path.join(d, "go_requests.json"))
    open(os.path.join(d, "go_stderr.txt"), "w").write(sub(open(os.path.join(od, "go_stderr.txt")).read()))
    n += 1
print(n, "fixtures")
