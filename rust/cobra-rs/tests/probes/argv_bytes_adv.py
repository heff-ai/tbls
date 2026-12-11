#!/usr/bin/env python3
"""More argv/environment byte cases on top of argv_bytes.py (its setup, binaries and
snapshots): `--` and `-c=`, repeated flags, `json://` paths with `..`/`./`/absolute/
twice/bad JSON, schemas holding a real U+10FF80..U+10FFFF, ls patterns matching parts of
UTF-8 names, `doc --rm-dist`/existing/`-f`/doc path on a file, ER images (contents masked
with MASK_SVG=1: graphviz-pure differs by design, ADR-009), other `out` formats to files,
config `${VAR}` expansion, lint failures, a non-UTF-8 working directory and `$PWD`,
`TMPDIR` for xlsx/doc/subcommands, environment names and values that are not UTF-8 (order
and bytes a subcommand receives), argv[0] that is not UTF-8, and `TBLS_DOC_PATH` with a
`schema.json`.

Usage: MASK_SVG=1 argv_bytes_adv.py <scratch dir> [case-name-substring]
"""
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import argv_bytes as ab  # noqa: E402

SEQS = ab.SEQS
MASK_SVG = os.environ.get("MASK_SVG") == "1"


def extra_setup(work):
    base = ab.setup(work)
    mark = os.path.join(base, b".adv")
    if os.path.exists(mark):
        return base
    s = json.load(open(os.path.join(base, b"schema.json")))
    s2 = json.loads(json.dumps(s))
    s2["tables"].append({"name": "x\U0010ff80y", "type": "TABLE", "comment": "c\U0010ffffd",
                         "columns": [{"name": "c\U0010ff90", "type": "int", "nullable": False}]})
    with open(os.path.join(base, b"esc.json"), "w") as f:
        json.dump(s2, f, ensure_ascii=False)
    for k, x in SEQS.items():
        with open(os.path.join(base, b"badjson" + x + b".json"), "wb") as f:
            f.write(b"{\"name\": ")
        with open(os.path.join(base, b"esc" + x + b".json"), "w") as f:
            json.dump(s2, f, ensure_ascii=False)
        pre = os.path.join(base, b"pre" + x)
        os.makedirs(os.path.join(pre, b"sub" + x))
        for n in (b"README.md", b"f" + x, b"g\xfe"):
            open(os.path.join(pre, n), "wb").write(b"old\n")
        open(os.path.join(pre, b"sub" + x, b"z"), "wb").write(b"z\n")
        with open(os.path.join(base, b"envc" + x + b".yml"), "wb") as f:
            f.write(b"dsn: json://${XV}\ner:\n  format: mermaid\n")
        with open(os.path.join(base, b"lintc" + x + b".yml"), "wb") as f:
            f.write(b"dsn: json://schema.json\ner:\n  format: mermaid\nlint:\n  requireTableComment:\n    enabled: true\n")
        with open(os.path.join(base, b"invy" + x + b".yml"), "wb") as f:
            f.write(b"dsn: json://schema.json\ndocPath: d" + x + b"\n")
        with open(os.path.join(base, b"svgc" + x + b".yml"), "wb") as f:
            f.write(b"dsn: json://schema.json\ner:\n  format: svg\n")
    with open(os.path.join(base, b"envc.yml"), "wb") as f:
        f.write(b"dsn: json://${XV}\ner:\n  format: mermaid\n")
    with open(os.path.join(base, b"docenv.yml"), "wb") as f:
        f.write(b"dsn: json://schema.json\ndocPath: ${XV}\ner:\n  format: mermaid\n")
    for k, x in SEQS.items():
        d = os.path.join(base, b"sj" + x)
        os.makedirs(d)
        shutil.copy(os.path.join(base, b"esc.json"), os.path.join(d, b"schema.json"))
        os.makedirs(os.path.join(base, b"sjd" + x, b"schema.json"))
    open(mark, "wb").write(b"")
    return base


def cases():
    out = []

    def add(name, argv, env=None, cwd=None, pwd=None, argv0=None):
        out.append((name, argv, env or {}, cwd, (pwd, argv0)))

    for k, x in SEQS.items():
        add(f"dd-ls-{k}", [b"ls", b"--", x])
        add(f"dd-doc-{k}", [b"doc", b"--", b"json://schema.json", b"out" + x])
        add(f"short-eq-config-{k}", [b"ls", b"-c=conf" + x + b".yml"])
        add(f"short-cluster-doc-{k}", [b"doc", b"-fcconf" + x + b".yml"])
        add(f"repeat-o-{k}", [b"out", b"json://schema.json", b"-o", b"o" + x, b"-o", b"p" + x])
        add(f"repeat-dsn-{k}", [b"ls", b"--dsn", b"json://missing" + x, b"--dsn", b"json://good" + x + b".json"])
        add(f"json-dotdot-{k}", [b"ls", b"json://dir" + x + b"/../good" + x + b".json"])
        add(f"json-dot-{k}", [b"out", b"json://./good" + x + b".json", b"-t", b"yaml"])
        add(f"json-abs-{k}", [b"ls", b"json://@CWD@/good" + x + b".json"])
        add(f"json-abs-missing-{k}", [b"ls", b"json://@CWD@/nope" + x + b".json"])
        add(f"json-double-{k}", [b"ls", b"json://a" + x + b"json://good" + x + b".json"])
        add(f"json-badjson-{k}", [b"ls", b"json://badjson" + x + b".json"])
        add(f"json-badjson-out-{k}", [b"out", b"json://badjson" + x + b".json", b"-o", b"o" + x])
        add(f"json-empty-path-{k}", [b"ls", b"-c", b"conf" + x + b".yml", b"--dsn", b"json://"])
        # schemas holding a real escape character
        add(f"esc-ls-notfound-{k}", [b"ls", b"json://esc.json", x])
        add(f"esc-ls-match-{k}", [b"ls", b"json://esc.json", b"x*", x])
        add(f"esc-ls-l-{k}", [b"ls", b"-l", b"json://esc" + x + b".json"])
        add(f"esc-out-o-{k}", [b"out", b"json://esc.json", b"-o", b"o" + x])
        add(f"esc-out-md-{k}", [b"out", b"json://esc" + x + b".json", b"-t", b"md"])
        add(f"esc-out-yaml-o-{k}", [b"out", b"json://esc.json", b"-t", b"yaml", b"-o", b"o" + x])
        add(f"esc-out-dot-{k}", [b"out", b"json://esc" + x + b".json", b"-t", b"dot"])
        add(f"esc-out-mermaid-o-{k}", [b"out", b"json://esc.json", b"-t", b"mermaid", b"-o", b"m" + x])
        add(f"esc-doc-{k}", [b"doc", b"json://esc.json", b"out" + x])
        add(f"esc-lint-{k}", [b"lint", b"-c", b"lintc" + x + b".yml", b"json://esc.json"])
        add(f"esc-coverage-{k}", [b"coverage", b"json://esc" + x + b".json"])
        add(f"esc-coverage-json-{k}", [b"coverage", b"json://esc" + x + b".json", b"--format", b"json"])
        # ls patterns: byte vs rune semantics
        add(f"ls-q-{k}", [b"ls", b"json://uni.json", b"?t?", x])
        add(f"ls-dot-{k}", [b"ls", b"json://uni.json", b"..t..", x])
        add(f"ls-partial-{k}", [b"ls", b"json://uni.json", b"\xc3?t*", x])
        add(f"ls-partial2-{k}", [b"ls", b"json://uni.json", b"*\xa9", b"-c", b"conf" + x + b".yml"])
        # doc variants on escaped doc paths
        add(f"doc-rmdist-{k}", [b"doc", b"--rm-dist", b"json://schema.json", b"pre" + x])
        add(f"doc-exists-{k}", [b"doc", b"json://schema.json", b"pre" + x])
        add(f"doc-force-pre-{k}", [b"doc", b"-f", b"json://schema.json", b"pre" + x])
        add(f"doc-onfile-{k}", [b"doc", b"json://schema.json", b"good" + x + b".json"])
        add(f"doc-under-file-{k}", [b"doc", b"json://schema.json", b"good" + x + b".json/d"])
        add(f"doc-both-{k}", [b"doc", b"json://good" + x + b".json", b"out" + x])
        add(f"doc-abs-{k}", [b"doc", b"json://schema.json", b"@CWD@/a" + x + b"/b"])
        add(f"doc-without-er-{k}", [b"doc", b"--without-er", b"json://schema.json", b"o" + x])
        add(f"doc-adjust-sort-{k}", [b"doc", b"-j", b"--sort", b"json://uni.json", b"o" + x])
        add(f"doc-svg-{k}", [b"doc", b"-c", b"svgc" + x + b".yml", b"--dsn", b"json://good" + x + b".json"])
        add(f"doc-svg2-{k}", [b"doc", b"-t", b"svg", b"json://schema.json", b"o" + x])
        add(f"doc-png-{k}", [b"doc", b"-t", b"png", b"json://schema.json", b"o" + x])
        add(f"doc-env-docpath-arg-{k}", [b"doc", b"json://schema.json"], {b"TBLS_DOC_PATH": b"e" + x})
        add(f"doc-invalid-yaml-{k}", [b"doc", b"-c", b"invy" + x + b".yml"])
        add(f"ls-invalid-yaml-{k}", [b"ls", b"-c", b"invy.yml" + x])
        # out to files for other formats / errors
        for t in (b"dot", b"plantuml", b"mermaid", b"yaml", b"json", b"config"):
            add(f"out-{t.decode()}-o-{k}", [b"out", b"json://schema.json", b"-t", t, b"-o", b"o" + x])
        add(f"out-svg-nodir-{k}", [b"out", b"json://schema.json", b"-t", b"svg", b"-o", b"n" + x + b"/x.svg"])
        add(f"out-png-nodir-{k}", [b"out", b"json://schema.json", b"-t", b"png", b"-o", b"n" + x + b"/x.png"])
        add(f"out-xlsx-nodir-{k}", [b"out", b"json://schema.json", b"-t", b"xlsx", b"-o", b"n" + x + b"/x.xlsx"])
        add(f"out-table-{k}", [b"out", b"json://schema.json", b"--table", b"posts", b"-o", b"o" + x])
        # env expansion in config
        add(f"envexp-esc-{k}", [b"ls", b"-c", b"envc" + x + b".yml"], {b"XV": b"good" + x + b".json"})
        add(f"envexp-plain-{k}", [b"ls", b"-c", b"envc.yml"], {b"XV": b"good" + x + b".json"})
        add(f"envexp-docpath-{k}", [b"doc", b"-c", b"docenv.yml"], {b"XV": b"dd" + x})
        add(f"envexp-docpath-esc-{k}", [b"doc", b"-c", b"docenv.yml", b"--dsn", b"json://good" + x + b".json"], {b"XV": b"dd" + x})
        # lint with failures
        add(f"lint-fail-{k}", [b"lint", b"-c", b"lintc" + x + b".yml"])
        add(f"lint-fail-dsn-{k}", [b"lint", b"-c", b"lintc.yml", b"json://good" + x + b".json"])
        # flags
        add(f"help-eq-{k}", [b"ls", b"--help=" + x])
        add(f"long-name-eq-{k}", [b"ls", b"--config" + x + b"=a"])
        add(f"version-dsn-{k}", [b"version", b"--dsn", x])
        add(f"root-help-{k}", [b"--help", x])
        add(f"root-h-cluster-{k}", [b"-h" + x])
        add(f"root-c-then-cmd-{k}", [b"-c", b"conf" + x + b".yml", b"ls"])
        add(f"root-dsn-then-cmd-{k}", [b"--dsn", b"json://good" + x + b".json", b"ls"])
        add(f"ext-dd-{k}", [b"echo", b"--", x])
        add(f"ext-env-mix-{k}", [b"-c", b"conf.yml" + x, b"echo"], {b"TBLS_DSN": b"json://g" + x})
        # non-UTF-8 working directory / $PWD
        add(f"cwd-ls-{k}", [b"ls"], cwd=x)
        add(f"cwd-ls-missing-config-{k}", [b"ls", b"-c", b"missing.yml"], cwd=x)
        add(f"cwd-doc-{k}", [b"doc", b"json://schema.json", b"dd"], cwd=x)
        add(f"cwd-out-o-{k}", [b"out", b"-o", b"nodir/x"], cwd=x)
        add(f"cwd-ext-{k}", [b"-c", b"x.yml", b"echo"], cwd=x)
        add(f"cwd-esc-arg-{k}", [b"ls", b"-c", b"m" + x + b".yml"], cwd=x)
        add(f"pwd-ls-missing-config-{k}", [b"ls", b"-c", b"missing.yml"], pwd=x)
        add(f"pwd-doc-{k}", [b"doc", b"json://schema.json", b"dd"], pwd=x)
        add(f"pwd-esc-{k}", [b"ls", b"-c", b"m" + x + b".yml"], pwd=x)
        add(f"pwd-out-o-{k}", [b"out", b"-o", b"nodir/x"], pwd=x)
        for nm, dp in (("sj", b"sj" + x), ("sjslash", b"sj" + x + b"/"), ("sjdot", b"./sj" + x),
                       ("sjdir", b"sjd" + x), ("brace", b"{" + x), ("sjabs", b"@W@/w@SLOT@/sj" + x)):
            for cmd in ([b"ls"], [b"ls", b"-l"], [b"out", b"-t", b"yaml"], [b"coverage"], [b"lint"],
                        [b"ls", b"--table", b"posts"], [b"echo"], [b"ls", b"-c", b"conf" + x + b".yml"]):
                add(f"docpath-{nm}-{b'_'.join(cmd)[:12].decode('latin1')}-{k}", cmd, {b"TBLS_DOC_PATH": dp})
            add(f"docpath-arg-{nm}-{k}", [b"lint", b"json://schema.json", dp.replace(b"@W@", b"@CWD@/..").replace(b"/w@SLOT@", b"/w0")])
        add(f"tmpdir-xlsx-{k}", [b"out", b"json://schema.json", b"-t", b"xlsx", b"-o", b"o.xlsx"], {b"TMPDIR": b"@W@/t" + x})
        add(f"tmpdir-xlsx-esc-{k}", [b"out", b"json://schema.json", b"-t", b"xlsx", b"-o", b"o" + x + b".xlsx"], {b"TMPDIR": b"@W@/t" + x})
        add(f"tmpdir-doc-{k}", [b"doc", b"json://schema.json", b"o" + x], {b"TMPDIR": b"@W@/t" + x})
        add(f"tmpdir-doc-svg-{k}", [b"doc", b"-t", b"svg", b"json://schema.json", b"o"], {b"TMPDIR": b"@W@/t" + x})
        add(f"tmpdir-ext-c-{k}", [b"-c", b"conf" + x + b".yml", b"echo"], {b"TMPDIR": b"@W@/t" + x})
        add(f"out-svg-o-{k}", [b"out", b"json://schema.json", b"-t", b"svg", b"-o", b"o" + x + b".svg"])
        add(f"out-png-o-{k}", [b"out", b"json://schema.json", b"-t", b"png", b"-o", b"o" + x + b".png"])
        add(f"dsn-dash-{k}", [b"ls", b"--dsn", b"-" + x])
        add(f"c-dash-{k}", [b"ls", b"-c", b"-" + x])
        add(f"envdump-{k}", [b"envdump", b"a"], {b"K" + x: b"v" + x, b"TBLS_DSN": b"json://good" + x + b".json"})
        add(f"envdump-key-{k}", [b"envdump"], {b"K" + x: b"v" + x})
        add(f"envkey-ls-{k}", [b"ls"], {b"K" + x: b"v" + x})
        add(f"envkey-doc-{k}", [b"doc", b"json://schema.json", b"o"], {b"K" + x: b"v" + x})
        for a in ([b"version"], [b"--help"], [b"completion", b"bash"], [b"echo", b"a"], [b"ls"],
                  [b"ls", x], [b"doc", b"json://schema.json", b"o" + x], [b"nope"], [b"out", b"-t", x],
                  [b"__complete", b"l"]):
            add(f"argv0-{b'_'.join(a)[:20].hex()}-{k}", a, argv0=b"t" + x + b"bls")
    add("lintc-plain", [b"lint", b"-c", b"lintc.yml"])
    return out


def snapshot_masked(d):
    snap = ab.snapshot(d)
    if MASK_SVG:
        for k, v in list(snap.items()):
            if k.endswith(b".svg") or k.endswith(b".png"):
                snap[k] = v[:2]
    return snap


def run(work, binary, argv, env, cwd_name, cwd_extra, opts):
    pwd_extra, argv0 = opts
    run_dir = os.path.join(work, cwd_name)
    tmp = env.get(b"TMPDIR", os.path.join(work, b"tmp-" + cwd_name))
    for d in (run_dir, tmp):
        if os.path.lexists(d):
            if os.path.islink(d):
                os.remove(d)
            else:
                shutil.rmtree(d)
    shutil.copytree(extra_setup(work), run_dir)
    os.makedirs(tmp)
    real_cwd = run_dir
    link = None
    if cwd_extra is not None:
        real_cwd = os.path.join(run_dir, b"c" + cwd_extra)
        shutil.copytree(extra_setup(work), real_cwd)
    pwd = real_cwd
    if pwd_extra is not None:
        link = os.path.join(work, b"l" + pwd_extra + cwd_name)
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(real_cwd, link)
        pwd = link
    log = os.path.join(work, b"fallback-" + cwd_name + b".log")
    if os.path.exists(log):
        os.remove(log)
    e = {
        b"PATH": os.path.join(work, b"bin") + b":/usr/bin:/bin",
        b"HOME": os.path.join(work, b"home"),
        b"TMPDIR": tmp,
        b"LANG": b"C.UTF-8",
        b"PWD": pwd,
        b"RUST_ANYTHING_FALLBACK_LOG": log,
    }
    for k, v in env.items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    argv = [a.replace(b"@CWD@", pwd) for a in argv]
    exe = binary
    if argv0 is not None:
        d = os.path.join(work, b"a0-" + cwd_name)
        os.makedirs(d, exist_ok=True)
        exe = os.path.join(d, argv0)
        if os.path.lexists(exe):
            os.remove(exe)
        os.symlink(binary, exe)
    p = subprocess.run([exe] + argv, cwd=real_cwd, env=e, capture_output=True, timeout=120)
    declined = os.path.exists(log) and os.path.getsize(log) > 0
    if not os.path.exists(run_dir) or not os.path.exists(tmp):
        raise RuntimeError(f"run dir or tmp gone after {binary!r} {argv!r} {env!r}: {p.stdout!r} {p.stderr!r}")
    result = (p.stdout, p.stderr, p.returncode, snapshot_masked(run_dir), snapshot_masked(tmp))
    shutil.rmtree(run_dir)
    shutil.rmtree(tmp)
    if link:
        os.remove(link)
    return result, declined


def one(job):
    work, slot, (name, argv, env, cwd_x, pwd_x) = job
    env = {k: (v.replace(b"@W@", work) if v is not None else None) for k, v in env.items()}
    cwd = b"w" + slot
    if b"TMPDIR" in env:
        env[b"TMPDIR"] += slot
    env = {k: (v.replace(b"@SLOT@", slot) if v is not None else None) for k, v in env.items()}
    go, _ = run(work, ab.GO, argv, env, cwd, cwd_x, pwd_x)
    rs, declined = run(work, ab.RUST, argv, env, cwd, cwd_x, pwd_x)
    lines = []
    if go != rs:
        lines.append(f"MISMATCH {name} argv={argv!r} env={env!r}")
        for label, a, b in zip(["stdout", "stderr", "code", "files", "tmp"], go, rs):
            if a == b:
                continue
            if isinstance(a, dict):
                keys = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
                a = {k: a.get(k) for k in keys}
                b = {k: b.get(k) for k in keys}
            lines.append(f"  {label}:\n    go: {a!r}\n    rs: {b!r}")
        verdict = "mismatched"
    elif declined:
        verdict = "declined"
    else:
        verdict = "identical"
    return name, verdict, lines


def _with_slot(work, slots, case):
    slot = slots.get()
    try:
        try:
            return one((work, slot, case))
        except Exception as e:  # noqa: BLE001
            return case[0], "mismatched", [f"ERROR {case[0]}: {e!r}"]
    finally:
        slots.put(slot)


def main():
    import concurrent.futures
    import multiprocessing
    work = os.fsencode(os.path.abspath(sys.argv[1]))
    pick = sys.argv[2] if len(sys.argv) > 2 else ""
    jobs_n = int(os.environ.get("JOBS", "4"))
    os.makedirs(work, exist_ok=True)
    extra_setup(work)
    b = ab.bins(work)
    dump = os.path.join(b, b"tbls-envdump")
    if not os.path.exists(dump):
        with open(dump, "w") as f:
            f.write("#!/usr/bin/env python3\nimport os,sys\nfor k, v in os.environb.items():\n    sys.stdout.buffer.write(k.hex().encode()+b'='+(v.hex().encode() if k != b'TBLS_SCHEMA' else os.path.basename(v)[:11])+b'\\n')\nfor a in sys.argv: sys.stdout.buffer.write(os.fsencode(a).hex().encode()+b'\\n')\n")
        os.chmod(dump, 0o755)
    # lintc.yml (UTF-8 name) for the mixed cases
    base = extra_setup(work)
    if not os.path.exists(os.path.join(base, b"lintc.yml")):
        shutil.copy(os.path.join(base, b"lintc\xff.yml"), os.path.join(base, b"lintc.yml"))
    stats = {"cases": 0, "identical": 0, "declined": 0, "mismatched": 0}
    fams = {}
    todo = [c for c in cases() if pick in c[0]]
    manager = multiprocessing.Manager()
    slots = manager.Queue()
    for i in range(jobs_n):
        slots.put(str(i).encode())
    with concurrent.futures.ProcessPoolExecutor(jobs_n) as ex:
        futs = [ex.submit(_with_slot, work, slots, c) for c in todo]
        for f in futs:
            name, verdict, lines = f.result()
            for line in lines:
                print(line, flush=True)
            stats["cases"] += 1
            stats[verdict] += 1
            fam = name.rsplit("-", 1)[0] if any(name.endswith("-" + k) for k in SEQS) else name
            d = fams.setdefault(fam, {"identical": 0, "declined": 0, "mismatched": 0})
            d[verdict] += 1
    for fam, f in sorted(fams.items()):
        print(f"{fam:34} identical {f['identical']:3}  declined {f['declined']:3}  mismatched {f['mismatched']:3}")
    print(json.dumps(stats))
    return 1 if stats["mismatched"] else 0


if __name__ == "__main__":
    sys.exit(main())
