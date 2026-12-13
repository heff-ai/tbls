#!/usr/bin/env python3
"""tbls Go vs Rust benchmark driver.

  bench.py list                      print the case matrix
  bench.py parity [GROUP...]         run each case once per binary and compare outputs
  bench.py time   [GROUP...]         hyperfine (wall) + getrusage runs (RSS, user, sys) per case

Binaries: bin/tbls-go, bin/tbls-rust (and bin/tbls-rust-lto for the `lto` groups).
Raw data goes to raw/: hf_<case>.json (hyperfine) and rusage.csv (one row per run).
"""
import csv, filecmp, hashlib, json, os, shutil, subprocess, sys, time

B = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = "/home/user/tbls"
HF = f"{B}/tools/bin/hyperfine"
RAW = f"{B}/raw"
O = f"{B}/o"
CFG = f"{B}/bench.yml"
PG = "pg://postgres:pgpass@localhost:55413"
TD = f"{REPO}/testdata"
SQLITE = f"{B}/testdb.sqlite3"  # scratch copy: testdata/testdb.sqlite3 is never opened
DYNENV = {"AWS_ENDPOINT_URL": "http://localhost:18000", "AWS_ACCESS_KEY_ID": "dummy",
          "AWS_SECRET_ACCESS_KEY": "dummy", "AWS_DEFAULT_REGION": "ap-northeast-1"}

# small DB sources: name -> (dsn, config, env)
DBS = {
    "postgres": (f"{PG}/testdb?sslmode=disable", f"{TD}/test_tbls_postgres.yml", {}),
    "mysql": ("my://root:mypass@localhost:33308/testdb", f"{TD}/test_tbls.yml", {}),
    "sqlite": (f"sq://{SQLITE}", f"{TD}/test_tbls.yml", {}),
    "mssql": ("ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb", f"{TD}/test_tbls_mssql.yml", {}),
    "clickhouse": ("clickhouse://default@localhost:9000/testdb", CFG, {}),
    "mongo": ("mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin", CFG, {}),
    "dynamodb": ("dynamodb://ap-northeast-1", f"{TD}/test_tbls_dynamodb.yml", DYNENV),
}
ONE_TABLE = {"small": "public.users", "medium": "sales.user_00004", "large": "public.media_00020"}
OUT_FORMATS = ["json", "yaml", "dot", "md", "xlsx", "plantuml", "mermaid", "config"]


def case(group, name, schema, source, args, *, kind="file", env=None, ignore_exit=False,
         runs=15, warmup=2, er=False, ref=None, only=None):
    return dict(id=f"{group}.{name}", group=group, name=name, schema=schema, source=source,
                args=args, kind=kind, env=env or {}, ignore_exit=ignore_exit, runs=runs,
                warmup=warmup, er=er, ref=ref, only=only)


def json_cases(schema, runs, warm, big=False):
    g = f"{schema}-json"
    dsn = f"json://{B}/schemas/{schema}.json"
    c = []
    ref = f"{O}/ref-{g}"
    c.append(case(g, "doc-svg", schema, "json", ["doc", dsn, "{OUT}", "-c", CFG, "-f", "--rm-dist"],
                  kind="dir", er=True, runs=2 if big else runs, warmup=warm))
    c.append(case(g, "doc-noer", schema, "json", ["doc", dsn, "{OUT}", "-c", CFG, "-f", "--rm-dist", "--without-er"],
                  kind="dir", runs=runs, warmup=warm))
    if not big:
        c.append(case(g, "doc-png", schema, "json", ["doc", dsn, "{OUT}", "-c", CFG, "-f", "--rm-dist", "-t", "png"],
                      kind="dir", er=True, runs=runs, warmup=warm))
        c.append(case(g, "doc-mermaid", schema, "json", ["doc", dsn, "{OUT}", "-c", CFG, "-f", "--rm-dist", "-t", "mermaid"],
                      kind="dir", runs=runs, warmup=warm))
    for f in OUT_FORMATS:
        c.append(case(g, f"out-{f}", schema, "json", ["out", dsn, "-c", CFG, "-t", f, "-o", "{OUT}"],
                      runs=runs, warmup=warm, only=("rust",) if big and f in ("xlsx", "config") else None))
    for f in (["svg"] if big else ["svg", "png", "jpg"]):
        c.append(case(g, f"er-schema-{f}", schema, "json", ["out", dsn, "-c", CFG, "-t", f, "-o", "{OUT}"],
                      er=True, runs=3 if big else runs, warmup=warm))
    for f in ["svg", "png", "jpg"]:
        c.append(case(g, f"er-table-{f}", schema, "json",
                      ["out", dsn, "-c", CFG, "-t", f, "--table", ONE_TABLE[schema], "-o", "{OUT}"],
                      er=True, runs=runs, warmup=warm))
    c.append(case(g, "lint", schema, "json", ["lint", dsn, "-c", CFG], kind="stdout", ignore_exit=True,
                  runs=runs, warmup=warm))
    c.append(case(g, "diff", schema, "json", ["diff", dsn, ref, "-c", CFG], kind="stdout", runs=runs,
                  warmup=warm, ref=(dsn, CFG, {})))
    c.append(case(g, "ls", schema, "json", ["ls", "--dsn", dsn, "-c", CFG], kind="stdout", runs=runs, warmup=warm))
    c.append(case(g, "coverage", schema, "json", ["coverage", dsn, "-c", CFG], kind="stdout", runs=runs, warmup=warm))
    return c


def db_cases(g, schema, source, dsn, cfg, env, runs, warm, full=True):
    ref = f"{O}/ref-{g}"
    c = []
    if full:
        c.append(case(g, "doc-svg", schema, source, ["doc", dsn, "{OUT}", "-c", cfg, "-f", "--rm-dist"],
                      kind="dir", env=env, er=True, runs=runs, warmup=warm))
    c.append(case(g, "doc-noer", schema, source, ["doc", dsn, "{OUT}", "-c", cfg, "-f", "--rm-dist", "--without-er"],
                  kind="dir", env=env, runs=runs, warmup=warm))
    c.append(case(g, "out-json", schema, source, ["out", dsn, "-c", cfg, "-t", "json", "-o", "{OUT}"],
                  env=env, runs=runs, warmup=warm))
    c.append(case(g, "lint", schema, source, ["lint", dsn, "-c", cfg], kind="stdout", env=env,
                  ignore_exit=True, runs=runs, warmup=warm))
    c.append(case(g, "diff", schema, source, ["diff", dsn, ref, "-c", cfg], kind="stdout", env=env,
                  runs=runs, warmup=warm, ref=(dsn, cfg, env)))
    c.append(case(g, "ls", schema, source, ["ls", "--dsn", dsn, "-c", cfg], kind="stdout", env=env, runs=runs, warmup=warm))
    c.append(case(g, "coverage", schema, source, ["coverage", dsn, "-c", cfg], kind="stdout", env=env,
                  runs=runs, warmup=warm))
    return c


def all_cases():
    c = []
    c.append(case("startup", "version", "-", "-", ["version"], kind="stdout", runs=50, warmup=5))
    c.append(case("startup", "help", "-", "-", ["--help"], kind="stdout", runs=50, warmup=5))
    c += json_cases("small", 20, 3)
    for name, (dsn, cfg, env) in DBS.items():
        c += db_cases(f"small-{name}", "small", name, dsn, cfg, env, 15, 2)
    c += json_cases("medium", 10, 1)
    c += db_cases("medium-postgres", "medium", "postgres", f"{PG}/tbls_bench_medium?sslmode=disable", CFG, {}, 10, 1)
    c += json_cases("large", 5, 0, big=True)
    c += db_cases("large-postgres", "large", "postgres", f"{PG}/tbls_bench_large?sslmode=disable", CFG, {}, 3, 0,
                  full=False)
    return c


LTO_IDS = ["startup.version", "startup.help", "small-json.doc-svg", "small-json.out-md", "small-json.er-schema-png",
           "medium-json.doc-svg", "medium-json.doc-noer", "medium-json.er-schema-svg", "medium-json.lint",
           "large-json.doc-noer", "large-json.out-json", "large-json.lint", "large-json.out-md"]


def binaries(group_kind):
    if group_kind == "lto":
        return ["go", "rust", "rust-lto"]
    return ["go", "rust"]


def outpath(c, b):
    ext = {"dir": ""}.get(c["kind"], "")
    if c["kind"] == "file":
        fmt = c["args"][c["args"].index("-t") + 1]
        ext = "." + fmt
    return f"{O}/{c['id']}-{b}{ext}"


def argv(c, b):
    return [f"{B}/bin/tbls-{b}"] + [a.replace("{OUT}", outpath(c, b)) for a in c["args"]]


def env_of(c):
    e = dict(os.environ)
    e.update(c["env"])
    return e


def wait_quiet(limit=1.0, maxwait=1800):
    t0 = time.time()
    while True:
        la = os.getloadavg()[0]
        busy = subprocess.run("ps -eo comm= | grep -E '^(cargo|rustc|go|cc1|ld|sccache-dist)$' | sort | uniq -c",
                              shell=True, capture_output=True, text=True).stdout.strip()
        if la < limit and not busy:
            return la
        if time.time() - t0 > maxwait:
            print(f"  ! still busy after {maxwait}s (load {la:.2f}, {busy!r}); continuing", flush=True)
            return la
        time.sleep(10)


def make_refs(cases):
    """Reference doc dirs for diff (generated once by the Go build, used by both binaries)."""
    for c in cases:
        if c["ref"] and not os.path.isdir(f"{O}/ref-{c['group']}"):
            dsn, cfg, env = c["ref"]
            e = dict(os.environ); e.update(env)
            subprocess.run([f"{B}/bin/tbls-rust", "doc", dsn, f"{O}/ref-{c['group']}", "-c", cfg, "-f"],
                           env=e, check=True, stdout=subprocess.DEVNULL)


def tree(p):
    out = {}
    if os.path.isfile(p):
        return {"": hashlib.sha256(open(p, "rb").read()).hexdigest()}
    for root, _, files in os.walk(p):
        for f in files:
            fp = os.path.join(root, f)
            out[os.path.relpath(fp, p)] = hashlib.sha256(open(fp, "rb").read()).hexdigest()
    return out


IMG = (".svg", ".png", ".jpg")


def norm_d8(out):
    import re
    lines = []
    for l in out.split(b"\n"):
        if b"unrelated (isolated) table exists." in l:
            m = re.search(rb"\[(.*)\]", l)
            if m:
                l = l[:m.start(1)] + b" ".join(sorted(m.group(1).split())) + l[m.end(1):]
        lines.append(l)
    return b"\n".join(lines)


def parity(cases):
    make_refs(cases)
    rows = []
    for c in cases:
        res = {}
        for b in ["go", "rust"]:
            op = outpath(c, b)
            shutil.rmtree(op, ignore_errors=True) if os.path.isdir(op) else (os.path.exists(op) and os.remove(op))
            p = subprocess.run(argv(c, b), env=env_of(c), capture_output=True, timeout=3600)
            so = p.stdout.replace(op.encode(), b"{OUT}")
            res[b] = (p.returncode, so, p.stderr.replace(op.encode(), b"{OUT}"), tree(op) if c["kind"] in ("dir", "file") and os.path.exists(op) else {})
        g, r = res["go"], res["rust"]
        notes = []
        tg, tr = g[3], r[3]
        if c["kind"] in ("dir", "file") and not tg:
            notes.append("no output produced")
        if g[0] != 0 and g[0] == r[0] and not c["ignore_exit"]:
            notes.append(f"both exit {g[0]}: {g[2][:120]!r}")
        if g[0] != r[0]:
            notes.append(f"exit go={g[0]} rust={r[0]}")
        so_g, so_r = g[1], r[1]
        if c["name"] == "version":
            so_g = so_r = b""  # version strings differ by design (build metadata)
        d8 = False
        if so_g != so_r and c["kind"] == "stdout":
            for _ in range(20):  # Go map iteration order (ADR-026 D8): is Rust's output one of Go's?
                q = subprocess.run(argv(c, "go"), env=env_of(c), capture_output=True, timeout=3600)
                if q.stdout == so_r:
                    d8 = True
                    break
        if so_g != so_r and not d8 and norm_d8(so_g) == norm_d8(so_r):
            d8 = True  # only the order inside the unrelatedTable list differs (Go: random for >8 tables)
        if so_g != so_r and not d8:
            notes.append("stdout differs")
        if g[2] != r[2]:
            notes.append("stderr differs")
        tg, tr = g[3], r[3]
        if set(tg) != set(tr):
            notes.append(f"file sets differ: go-only={sorted(set(tg)-set(tr))[:5]} rust-only={sorted(set(tr)-set(tg))[:5]}")
        diff_files = [k for k in tg if k in tr and tg[k] != tr[k]]
        img = [k for k in diff_files if (k or outpath(c, 'go')).endswith(IMG)]
        xlsx = [k for k in diff_files if (k or outpath(c, 'go')).endswith(".xlsx")]
        other = [k for k in diff_files if k not in img and k not in xlsx]
        if other:
            notes.append(f"{len(other)} files differ: {other[:5]}")
        approved = []
        if img:
            approved.append(f"{len(img)} ER image(s) differ (ADR-009/013)")
        if xlsx:
            approved.append("xlsx bytes differ (ADR-028)")
        if d8:
            approved.append("stdout order is one of Go's map orders (ADR-026 D8)")
        verdict = "identical" if not notes and not approved else ("approved-deviation" if not notes else "DIFFERENT")
        rows.append(dict(case=c["id"], verdict=verdict, files=len(tg), notes="; ".join(notes), approved="; ".join(approved),
                         go_exit=g[0], rust_exit=r[0]))
        print(f"{c['id']:40s} {verdict:20s} files={len(tg):5d} {'; '.join(notes + approved)}", flush=True)
        path = f"{RAW}/parity.csv"
        new = not os.path.exists(path)
        with open(path, "a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[-1].keys()))
            if new:
                w.writeheader()
            w.writerow(rows[-1])
        if verdict == "DIFFERENT":
            print("   go stderr:", g[2][:300], "\n   rust stderr:", r[2][:300])


def rusage_run(cmd, env):
    t = time.perf_counter()
    p = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, st, ru = os.wait4(p.pid, 0)
    return time.perf_counter() - t, ru.ru_utime, ru.ru_stime, ru.ru_maxrss, os.waitstatus_to_exitcode(st)


def timing(cases, bins=("go", "rust"), tag=""):
    make_refs(cases)
    groups = []
    for c in cases:
        if c["group"] not in groups:
            groups.append(c["group"])
    rpath = f"{RAW}/rusage{tag}.csv"
    new = not os.path.exists(rpath)
    rf = open(rpath, "a", newline="")
    w = csv.writer(rf)
    if new:
        w.writerow(["case", "binary", "run", "wall_s", "user_s", "sys_s", "maxrss_kb", "exit", "loadavg1"])
    for g in groups:
        la = wait_quiet()
        print(f"== group {g} (load {la:.2f})", flush=True)
        for c in [c for c in cases if c["group"] == g]:
            cmds = []
            cb = c["only"] or bins
            for b in cb:
                cmds += ["-n", b, subprocess.list2cmdline(argv(c, b))]
            hf = [HF, "-N", "--style", "none", "--warmup", str(c["warmup"]), "--runs", str(c["runs"]),
                  "--export-json", f"{RAW}/hf{tag}_{c['id']}.json"]
            if c["ignore_exit"]:
                hf.append("-i")
            p = subprocess.run(hf + cmds, env=env_of(c), capture_output=True, text=True)
            if p.returncode != 0:
                print(f"  ! hyperfine failed for {c['id']}: {p.stderr[-400:]}", flush=True)
                continue
            d = json.load(open(f"{RAW}/hf{tag}_{c['id']}.json"))
            med = {r.get("name", r["command"]): r["summary"]["time_wall_clock"]["median"] for r in d["results"]}
            # per-run getrusage data as hyperfine measured it (wait4: wall, user, sys, max RSS)
            for r in d["results"]:
                for i, m in enumerate(r["measurements"]):
                    w.writerow([c["id"], r.get("name", r["command"]), i, f"{m['time_wall_clock']['value']:.6f}",
                                f"{m['time_user']['value']:.6f}", f"{m['time_system']['value']:.6f}",
                                int(m["memory_peak_resident"]["value"] // 1024), m["exit_code"], f"{os.getloadavg()[0]:.2f}"])
            rf.flush()
            ratio = " ".join(f"{b}={med[b]*1000:.1f}ms" for b in cb)
            rg = f"rust/go={med['rust']/med['go']:.3f}" if "go" in med else ""
            print(f"  {c['id']:40s} {ratio}  {rg}", flush=True)
    rf.close()


def select(cases, sel):
    if not sel:
        return cases
    return [c for c in cases if c["group"] in sel or c["id"] in sel]


if __name__ == "__main__":
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(O, exist_ok=True)
    cmd, sel = sys.argv[1], sys.argv[2:]
    cs = all_cases()
    if cmd == "list":
        for c in select(cs, sel):
            print(c["id"], c["runs"], " ".join(argv(c, "rust")))
    elif cmd == "parity":
        parity(select(cs, sel))
    elif cmd == "time":
        timing(select(cs, sel))
    elif cmd == "lto":
        timing([c for c in cs if c["id"] in LTO_IDS], bins=("go", "rust", "rust-lto"), tag="_lto")


def cold(bins=("go", "rust")):
    """Cold start: evict the binary from the page cache before each run (posix_fadvise DONTNEED)."""
    la = wait_quiet()
    print(f"== cold startup (load {la:.2f})", flush=True)
    for name, args in [("version", ["version"]), ("help", ["--help"])]:
        cmds, preps = [], []
        for b in bins:
            exe = f"{B}/bin/tbls-{b}"
            cmds += ["-n", b, subprocess.list2cmdline([exe] + args)]
            preps += ["--prepare", f"python3 {B}/scripts/evict.py {exe}"]
        out = f"{RAW}/hf_cold_{name}.json"
        subprocess.run([HF, "-N", "--style", "none", "--runs", "30"] + preps + cmds + ["--export-json", out], check=True,
                       capture_output=True)
        d = json.load(open(out))
        print("  ", name, {r.get("name", r["command"]): round(r["summary"]["time_wall_clock"]["median"] * 1000, 2) for r in d["results"]})


if __name__ == "__main__" and sys.argv[1] == "cold":
    cold(tuple(sys.argv[2:]) or ("go", "rust"))
