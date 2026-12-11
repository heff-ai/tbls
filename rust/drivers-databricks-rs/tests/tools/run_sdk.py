#!/usr/bin/env python3
"""Differential run of SDK scenarios: mock + Go probe vs mock + Rust probe. Compares the
result (error text or tbls JSON), the requests the mock saw and stderr (log stamps
normalized). usage: run_sdk.py [names...]"""
import json, os, re, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = "/home/user/tbls/rust/drivers-databricks-rs"
MOCK = os.path.join(CRATE, "target/debug/examples/mockserver")
RPROBE = os.path.join(CRATE, "target/debug/examples/rustprobe")
GPROBE = os.environ.get("GPROBE", "/tmp/claude-0/s/471792556918/scratchpad/probes/databricks/probe")
STAMP = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ", re.M)

# ADR-019: User-Agent tokens the port does not send; removed from Go's requests only (the same
# rule as frontdoor.py and tests/replay.rs).
ADR019_DROPPED = ("go/", "os/", "upstream/", "upstream-version/", "auth/", "cicd/", "runtime/",
                  "agent/", "meta-harness/")


def adr019_go(r):
    h = r.get("headers")
    ua = h.get("User-Agent") if isinstance(h, dict) else None
    if isinstance(ua, str) and ua.startswith(("unknown/0.0.0 databricks-sdk-go/",
                                               "godatabrickssqlconnector/")):
        ua = " ".join(t for t in ua.split(" ") if not t.startswith(ADR019_DROPPED))
        r = dict(r, headers=dict(h, **{"User-Agent": ua}))
    return r


def side(c, which, outdir):
    log = os.path.join(outdir, which + "_log.json")
    if os.path.exists(log): os.remove(log)
    m = subprocess.Popen([MOCK, c["scenario"], log], stdout=subprocess.PIPE, text=True)
    addr = m.stdout.readline().strip()
    env = {k: v.replace("@MOCK@", addr) for k, v in c["env"].items()}
    try:
        t0 = time.time()
        if which == "go":
            e = {"PATH": "/usr/bin:/bin"}; e.update(env)
            p = subprocess.run([GPROBE, addr, c["dsn"]], capture_output=True, text=True, env=e, timeout=900)
        else:
            ef = os.path.join(outdir, "env.json"); json.dump(env, open(ef, "w"))
            p = subprocess.run([RPROBE, addr, c["dsn"], ef], capture_output=True, text=True, timeout=900)
        dt = time.time() - t0
        time.sleep(0.3)
    finally:
        m.kill(); m.wait()
    try: res = json.loads(p.stdout.strip())
    except Exception: res = {"error": f"{which.upper()} CRASH: " + p.stderr[-1500:]}
    lg = json.loads(open(log).read().replace(addr, "@MOCK@")) if os.path.exists(log) else []
    if which == "go":
        lg = [adr019_go(r) for r in lg]
    err = STAMP.sub("<T> ", p.stderr)
    if which == "go":
        err = err.replace(addr, "@MOCK@")
    return res, lg, err, dt

def norm(res):
    res = dict(res); res.pop("dsn", None)
    if res.get("json"):
        j = json.loads(res["json"]); res["json"] = j
    return res

def main():
    cases = json.load(open(os.path.join(HERE, "cases.json")))
    only = set(sys.argv[1:])
    out = []
    for c in cases:
        if only and c["name"] not in only: continue
        od = os.path.join(HERE, "out", c["name"]); os.makedirs(od, exist_ok=True)
        g, glog, gerr, gdt = side(c, "go", od)
        r, rlog, rerr, rdt = side(c, "rust", od)
        for n, v in [("go.json", g), ("rust.json", r), ("go_requests.json", glog), ("rust_requests.json", rlog)]:
            json.dump(v, open(os.path.join(od, n), "w"), indent=1)
        open(os.path.join(od, "go_stderr.txt"), "w").write(gerr)
        open(os.path.join(od, "rust_stderr.txt"), "w").write(rerr)
        unsup = str(r.get("error") or "").startswith("UNSUPPORTED")
        verdict = "declined" if unsup else ("identical" if (norm(g) == norm(r) and glog == rlog and gerr == rerr) else "DIFFERENT")
        row = {"name": c["name"], "verdict": verdict, "out": norm(g) == norm(r), "log": glog == rlog, "stderr": gerr == rerr,
               "nreq": [len(glog), len(rlog)], "go_err": (g.get("error") or "")[:300], "rust_err": (r.get("error") or "")[:300], "go_s": round(gdt, 1)}
        out.append(row); print(json.dumps(row), flush=True)
    json.dump(out, open(os.path.join(HERE, "results.json" if not only else "results_partial.json"), "w"), indent=1)
    from collections import Counter
    print(Counter(r["verdict"] for r in out))
main()
