#!/usr/bin/env python3
"""Differential run: mock + Go probe, mock + Rust probe; compare output and requests.
usage: run.py <scenario.json> <dsn> [env.json] [outdir]"""
import json, os, subprocess, sys, time, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = "/home/user/tbls/rust/drivers-databricks-rs"
MOCK = os.path.join(CRATE, "target/debug/examples/mockserver")
RPROBE = os.path.join(CRATE, "target/debug/examples/rustprobe")
GPROBE = os.path.join(HERE, "probe")

def run_side(scen, dsn, envvars, side, outdir):
    log = os.path.join(outdir, side + "_log.json")
    if os.path.exists(log): os.remove(log)
    m = subprocess.Popen([MOCK, scen, log], stdout=subprocess.PIPE, text=True)
    addr = m.stdout.readline().strip()
    try:
        if side == "go":
            env = {"PATH": "/usr/bin:/bin", "HOME": tempfile.mkdtemp()}
            env.update(envvars)
            p = subprocess.run([GPROBE, addr, dsn], capture_output=True, text=True, env=env, timeout=600)
            out = p.stdout.strip()
            if p.returncode != 0:
                out = json.dumps({"dsn": dsn, "error": "GO CRASH: " + p.stderr[-2000:]})
        else:
            ef = os.path.join(outdir, "env.json")
            json.dump(envvars, open(ef, "w"))
            p = subprocess.run([RPROBE, addr, dsn, ef], capture_output=True, text=True, timeout=600)
            out = p.stdout.strip() or json.dumps({"dsn": dsn, "error": "RUST CRASH: " + p.stderr[-2000:]})
        time.sleep(0.3)
    finally:
        m.kill(); m.wait()
    res = json.loads(out)
    lg = json.load(open(log)) if os.path.exists(log) else []
    return res, lg

def norm(res):
    """Go orders relations of the same child table at random (map range + sort.Slice by
    table name): compare those groups as sets."""
    res = dict(res)
    if res.get("json"):
        j = json.loads(res["json"])
        if j.get("relations"):
            j["relations"] = sorted(j["relations"], key=lambda r: (r["table"], json.dumps(r, sort_keys=True)))
        res["json"] = json.dumps(j, sort_keys=True)
    return res

def main():
    scen, dsn = sys.argv[1], sys.argv[2]
    envvars = json.load(open(sys.argv[3])) if len(sys.argv) > 3 and sys.argv[3] != "-" else {}
    outdir = sys.argv[4] if len(sys.argv) > 4 else tempfile.mkdtemp()
    os.makedirs(outdir, exist_ok=True)
    g, glog = run_side(scen, dsn, envvars, "go", outdir)
    r, rlog = run_side(scen, dsn, envvars, "rust", outdir)
    json.dump(g, open(os.path.join(outdir, "go.json"), "w"), indent=1)
    json.dump(r, open(os.path.join(outdir, "rust.json"), "w"), indent=1)
    same_out = norm(g) == norm(r)
    sc = json.load(open(scen))
    if sc.get("unordered"):
        key = lambda l: json.dumps(l, sort_keys=True)
        same_log = sorted(glog, key=key) == sorted(rlog, key=key)
    else:
        same_log = glog == rlog
    print(json.dumps({"out": same_out, "log": same_log, "go_err": g.get("error"), "rust_err": r.get("error"), "nreq": [len(glog), len(rlog)], "dir": outdir}))
if __name__ == "__main__":
    main()
