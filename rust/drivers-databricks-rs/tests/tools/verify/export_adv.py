import json, os, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = "/home/user/tbls/rust/drivers-databricks-rs"
FX = os.path.join(CRATE, "tests/fixtures")
dst = os.path.join(CRATE, "tests/sdkfiles/adv")
if os.path.exists(dst): shutil.rmtree(dst)
shutil.copytree(os.path.join(HERE, "files"), dst)
for h in ("home2", "home3"): shutil.copytree(os.path.join(HERE, h), os.path.join(dst, h))
def sub(s):
    for a, b in [(os.path.join(HERE, "home2"), "@FILES@/adv/home2"), (os.path.join(HERE, "home3"), "@FILES@/adv/home3"),
                 (os.path.join(HERE, "files"), "@FILES@/adv"), (os.path.join(HERE, "home"), "@FILES@/home-unused")]:
        s = s.replace(a, b)
    return s
for d in os.listdir(FX):
    if d.startswith("sdk_adv_"): shutil.rmtree(os.path.join(FX, d))
skip = {"adv_gh_404_empty", "adv_ms_https_url", "adv_gcp_pat"}
n = 0
for cf, rf in [("adv_cases.json", "adv_results.json"), ("adv2_cases.json", "adv2_results.json"), ("adv3_cases.json", "adv3_results.json")]:
    cases = {c["name"]: c for c in json.load(open(os.path.join(HERE, cf)))}
    for r in json.load(open(os.path.join(HERE, rf))):
        name = r["name"]
        if name in skip or (r["verdict"] != "identical" and name != "adv_file_oidc_dir"):
            continue
        c = cases[name]; od = os.path.join(HERE, "out", name)
        d = os.path.join(FX, "sdk_" + name); os.makedirs(d)
        shutil.copy(c["scenario"], os.path.join(d, "scenario.json"))
        case = {"dsn": c["dsn"], "env": {k: sub(v) for k, v in c["env"].items()}, "unordered": False, "expect_unsupported": False}
        json.dump(case, open(os.path.join(d, "case.json"), "w"), indent=1)
        g = json.loads(sub(json.dumps(json.load(open(os.path.join(od, "go.json"))))))
        json.dump(g, open(os.path.join(d, "go.json"), "w"), indent=1)
        shutil.copy(os.path.join(od, "go_requests.json"), os.path.join(d, "go_requests.json"))
        open(os.path.join(d, "go_stderr.txt"), "w").write(sub(open(os.path.join(od, "go_stderr.txt")).read()))
        n += 1
print(n, "fixtures")
