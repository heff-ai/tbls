#!/usr/bin/env python3
"""Front-door E2E for MONGODB-AWS: Go `./tbls out -t json DSN` vs the front door
(`rust/app/target/debug/tbls`) per case of `tests/fixtures/aws/cases.json`, on the same
scripted servers (`examples/mockmongo standalones`, `examples/mockaws <case>`): exit code,
stdout, stderr, every AWS request and the MongoDB request log. A case the port declines runs
the original (the front door's fallback), so it can show extra requests.

usage (from the repository root, after `cargo build --examples` in this crate and building
both binaries): python3 rust/drivers-mongodb-rs/tests/frontdoor/aws.py [case ...]
"""
import json, os, re, shutil, subprocess, sys, tempfile, time
crate = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
root = os.path.abspath(os.path.join(crate, "../.."))
fx = crate + "/tests/fixtures/aws"
bins = {"go": root + "/tbls", "rs": root + "/rust/app/target/debug/tbls"}
mockmongo = crate + "/target/debug/examples/mockmongo"
mockaws = crate + "/target/debug/examples/mockaws"
cases = json.load(open(fx + "/cases.json"))
only = set(sys.argv[1:])
UUID = re.compile(r"RoleSessionName=[0-9a-f-]{36}&")
def run(c, which):
    tmp = tempfile.mkdtemp(prefix="tbls-fd-")
    os.makedirs(tmp + "/home"); os.makedirs(tmp + "/work")
    sub = lambda s: s.replace("$TMP", tmp).replace("$FIXTURES", fx)
    for p, content in c["files"].items():
        p = sub(p); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(sub(content))
    env = {"PATH": "/usr/bin:/bin", "HOME": tmp + "/home"}
    env.update({k: sub(v) for k, v in c["env"].items()})
    log = tmp + "/mongo.log"
    m = subprocess.Popen([mockmongo, "standalones", log])
    a = subprocess.Popen([mockaws, fx + "/cases.json", c["name"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert a.stdout.readline().strip() == "ready"
    for _ in range(100):
        if os.path.exists(log): break
        time.sleep(0.05)
    time.sleep(0.2)
    out = subprocess.run([bins[which], "out", "-t", "json", sub(c["dsn"])], capture_output=True, cwd=tmp + "/work", env=env, timeout=120)
    time.sleep(0.3)
    a.stdin.close(); http = json.loads(a.stdout.readline()); a.wait()
    m.terminate(); m.wait()
    norm = lambda s: UUID.sub("RoleSessionName=<uuid>&", s.replace(tmp, "$TMP"))
    reqs = open(log).read() if os.path.exists(log) else ""
    res = (out.returncode, norm(out.stdout.decode(errors="replace")), re.sub(r"Average RTT: \d+", "RTT", norm(out.stderr.decode(errors="replace"))), [norm(h) for h in http], reqs)
    shutil.rmtree(tmp)
    return res
same = diff = 0
for c in cases:
    if only and c["name"] not in only: continue
    g = run(c, "go"); r = run(c, "rs")
    if g == r:
        same += 1; print("SAME", c["name"], g[0], g[2][:120].replace("\n", " | "))
    else:
        diff += 1; print("DIFF", c["name"]); print(" go:", g[:3]); print(" rs:", r[:3]); print(" http eq", g[3] == r[3], "mongo eq", g[4] == r[4]); print(" go-err", repr(g[2][:600])); print(" rs-err", repr(r[2][:600])); print(" go-http", g[3]); print(" rs-http", r[3])
print(f"front door: {same} same, {diff} different")
