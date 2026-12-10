#!/usr/bin/env python3
"""Adversarial external-driver cases (independent verification, 2026-12-10), on top of
extdriver_e2e.py: PATH shapes, symlinks, schemes/URLs, DSN sources, JSON edge cases, exit codes,
core dumps, signals ignored/blocked and fds closed at start, large environments, DEBUG/GODEBUG,
DATABRICKS_LOG_LEVEL init lines before the driver stderr, diff/doc/lint/coverage/ls.

Usage: extdriver_adv.py <scratch dir with launchbin (launch.go.txt)> [case-name-substring]
Expected non-identical: out-svg, doc-with-er (ADR-009 graphviz-pure), out-xlsx (ADR-015 zip
container), stdout-devfull (the front door exits 1 on a stdout write error; Go ls ignores it).
"""
import sys, os, json, base64, signal, subprocess, shutil
sys.path.insert(0, "/home/user/tbls/rust/cmd-rs/tests/probes")
import extdriver_e2e as E

S = sys.argv[1]
only = sys.argv[2] if len(sys.argv) > 2 else ""
CORE = os.path.join(S, "coredir")
os.makedirs(CORE, exist_ok=True)
PROBE, GOOD, sh, emit = E.PROBE, E.GOOD, E.sh, E.emit
base_path = "/usr/bin:/bin"

def cases():
    c = []
    def add(name, drivers, argv, **kw):
        c.append(dict(name=name, drivers=drivers, argv=argv, **kw))
    out = ["out", "foodb://x", "-t", "json"]
    P = {"tbls-driver-foodb": PROBE}
    G = {"tbls-driver-foodb": GOOD}
    # lookup
    add("symlink-driver", {"real": GOOD, "tbls-driver-foodb": ("@symlink", "real")}, out)
    add("broken-symlink", {"tbls-driver-foodb": ("@symlink", "nonexistent")}, out)
    add("symlink-loop", {"tbls-driver-foodb": ("@symlink", "tbls-driver-foodb")}, out)
    add("path-entry-is-file", P, out, path="/etc/passwd:BIN:" + base_path)
    add("path-trailing-colon-cwd", P, out, path=base_path + ":", cwd_in_bin=True)
    add("path-dot-slash-bin", P, out, path="./bin:" + base_path, cwd_bin_parent=True)
    add("path-dotdot", P, out, path="../w/bin:" + base_path, cwd_bin_parent=True)
    add("path-dup-entries", P, out, path="BIN:BIN:" + base_path)
    add("path-long-entry", P, out, path="/" + "a" * 5000 + ":BIN:" + base_path)
    add("path-only-colons", P, out, path=":::", cwd_in_bin=True)
    add("path-empty-string", G, out, path="")
    add("path-dir-spaces", P, out, bindir_name="b i n")
    add("path-dir-unicode", P, out, bindir_name="ビン")
    add("path-first-noexec-second-ok", {"tbls-driver-foodb": (GOOD, 0o644), "../bin2/tbls-driver-foodb": PROBE}, out, path="BIN:BIN2:" + base_path)
    add("path-first-dir-second-ok", {"tbls-driver-foodb/x": GOOD, "../bin2/tbls-driver-foodb": PROBE}, out, path="BIN:BIN2:" + base_path)
    # schemes / urls
    add("scheme-dot-dash", {"tbls-driver-my.db-x": PROBE}, ["out", "my.db-x://h/d", "-t", "json"])
    add("scheme-digits", {"tbls-driver-x1": PROBE}, ["out", "x1://h", "-t", "json"])
    add("scheme-upper-mixed-missing", {}, ["out", "FooDB://x", "-t", "json"])
    add("url-pct-unicode", P, ["out", "foodb://us%40er:p%3Ass@h:99/db?q=日本&x=%zz#frag", "-t", "json"])
    add("url-space-query", P, ["out", "foodb://h/db?a=b c", "-t", "json"])
    add("url-empty-opaque", P, ["out", "foodb:", "-t", "json"])
    add("url-empty-authority", P, ["out", "foodb://", "-t", "json"])
    add("url-bad-port", P, ["out", "foodb://h:port/db", "-t", "json"])
    add("url-ipv6", P, ["out", "foodb://[::1]:5/db", "-t", "json"])
    add("url-ctl-char", P, ["out", "foodb://h/\x7f", "-t", "json"])
    add("url-bad-host-pct", P, ["out", "foodb://h%zz/db", "-t", "json"])
    # dsn sources
    add("config-env-expand", P, ["out", "-t", "json"], config="dsn: ${MYDSN}\n", env_extra=[b"MYDSN=foodb://from-env/x"])
    add("config-dsn-map", P, ["out", "-t", "json"], config="dsn:\n  url: foodb://map/x\n")
    add("tbls-dsn-env-source", P, ["out", "-t", "json"], env_extra=[b"TBLS_DSN=foodb://envsrc/x"])
    add("tbls-dsn-env-twice", P, ["out", "-t", "json"], env_extra=[b"TBLS_DSN=foodb://a", b"TBLS_DSN=foodb://b"])
    add("config-dsn-name-override", G, ["out", "-t", "json"], config="dsn: foodb://x\nname: renamed\ndesc: d\n")
    # json content
    rich = {"name": "r", "desc": "d", "tables": [{"name": "t", "type": "TABLE", "comment": "c", "columns": [{"name": "id", "type": "int", "nullable": False, "labels": [{"name": "l1"}]}], "labels": [{"name": "lab", "virtual": True}], "referenced_tables": ["u"]}, {"name": "u", "type": "VIEW", "def": "select 1", "columns": []}], "functions": [{"name": "f", "return_type": "int", "arguments": "a int", "type": "FUNCTION"}], "enums": [{"name": "e", "values": ["a", "b"]}], "viewpoints": [{"name": "vp", "desc": "x", "tables": ["t"]}], "labels": [{"name": "sl"}], "driver": {"name": "foodb", "database_version": "9", "meta": {"dict": {"Functions": "Stored procedures"}}}}
    rb = json.dumps(rich).encode()
    for fmt in ["json", "md", "yaml", "config", "dot"]:
        add("rich-out-" + fmt, {"tbls-driver-foodb": emit(rb)}, ["out", "foodb://x", "-t", fmt])
    add("rich-doc", {"tbls-driver-foodb": emit(rb)}, ["doc", "--without-er", "foodb://x", "out"])
    add("json-case-insensitive", {"tbls-driver-foodb": emit(b'{"NAME":"x","TABLES":[{"Name":"t","Type":"T","Columns":[{"NAME":"c","TYPE":"int","Nullable":true}]}]}')}, out)
    add("json-dup-keys", {"tbls-driver-foodb": emit(b'{"name":"a","name":"b","tables":[]}')}, out)
    add("json-unknown-fields", {"tbls-driver-foodb": emit(b'{"name":"a","zzz":[1,{"q":null}],"tables":[{"name":"t","bogus":1,"columns":[]}]}')}, out)
    add("json-tables-null", {"tbls-driver-foodb": emit(b'{"name":"a","tables":null,"relations":null}')}, out)
    add("json-relation-missing-col", {"tbls-driver-foodb": emit(b'{"name":"a","tables":[{"name":"t","columns":[{"name":"c","type":"int","nullable":true}]}],"relations":[{"table":"t","columns":["nope"],"parent_table":"t","parent_columns":["c"]}]}')}, out)
    add("json-relation-missing-parent", {"tbls-driver-foodb": emit(b'{"name":"a","tables":[{"name":"t","columns":[{"name":"c","type":"int","nullable":true}]}],"relations":[{"table":"t","columns":["c"],"parent_table":"zz","parent_columns":["c"]}]}')}, out)
    add("json-nullable-string", {"tbls-driver-foodb": emit(b'{"name":"a","tables":[{"name":"t","columns":[{"name":"c","type":"int","nullable":"yes"}]}]}')}, out)
    add("json-u2028", {"tbls-driver-foodb": emit('{"name":"a\u2028b<>&","tables":[{"name":"t\u2029","columns":[]}]}'.encode())}, out)
    add("json-big-string", {"tbls-driver-foodb": sh("printf '{\"name\":\"'; head -c 3000000 /dev/zero | tr '\\0' 'z'; printf '\"}'")}, out)
    add("json-whitespace-before", {"tbls-driver-foodb": emit(b'\n\n   \t{"name":"a"}\n\n')}, out)
    add("json-number-name-float", {"tbls-driver-foodb": emit(b'{"name":"a","tables":[{"name":"t","columns":[{"name":"c","type":"int","nullable":true,"default":5}]}]}')}, out)
    add("json-deep-object", {"tbls-driver-foodb": emit(b'{"x":' * 12000 + b'1' + b'}' * 12000)}, out)
    add("json-deep-ok-10000", {"tbls-driver-foodb": emit(b'{"x":' + b'[' * 9990 + b']' * 9990 + b'}')}, out)
    add("json-invalid-surrogate-esc", {"tbls-driver-foodb": emit(b'{"name":"\\udc00\\ud800\\u00"}')}, out)
    add("json-literal-truex", {"tbls-driver-foodb": emit(b'{"name":"a","tables":[{"name":"t","columns":[{"name":"c","nullable":tru}]}]}')}, out)
    add("json-neg-zero-leading", {"tbls-driver-foodb": emit(b'{"name":"a","tables":[{"name":"t","columns":[{"name":"c","nullable":true,"x":01}]}]}')}, out)
    add("json-bare-scalar-num", {"tbls-driver-foodb": emit(b'123')}, out)
    add("json-true", {"tbls-driver-foodb": emit(b'true')}, out)
    # process
    add("valid-json-then-exit1", {"tbls-driver-foodb": GOOD.replace("EOF\n", "EOF\nexit 1\n", 1).replace("cat <<'EOF'", "cat <<'EOF'", 1) + "exit 1\n"}, out)
    add("big-stdout-then-signal", {"tbls-driver-foodb": sh("head -c 200000 /dev/zero | tr '\\0' x; kill -TERM $$")}, out)
    add("close-stdout-exit0", {"tbls-driver-foodb": sh("exec >&-; echo gone >&2; exit 0")}, out)
    add("exec-false", {"tbls-driver-foodb": sh("exec /bin/false")}, out)
    add("exit-137", {"tbls-driver-foodb": sh("exit 137")}, out)
    add("exit-256", {"tbls-driver-foodb": sh("exit 256")}, out)
    add("core-dump-segv", {"tbls-driver-foodb": sh(f"cd {CORE}; ulimit -c unlimited; kill -SEGV $$; sleep 3")}, out)
    add("core-dump-abrt", {"tbls-driver-foodb": sh(f"cd {CORE}; ulimit -c unlimited; kill -ABRT $$; sleep 3")}, out)
    add("elf-true", {"tbls-driver-foodb": ("@copy", "/bin/true")}, out)
    add("reads-stdin", {"tbls-driver-foodb": sh("cat")}, out)
    add("stopped-self", {"tbls-driver-foodb": sh("kill -STOP $$ 2>/dev/null; sleep 0; exit 3")}, out, skip=True)
    add("shebang-args", {"tbls-driver-foodb": ("#!/bin/sh -e\nfalse\necho no\n", 0o755)}, out)
    add("shebang-too-long", {"tbls-driver-foodb": ("#!/" + "x" * 300 + "\n", 0o755)}, out)
    add("text-busy", {"tbls-driver-foodb": GOOD}, out, skip=True)
    # signals/fds at start
    add("sigchld-ignored", P, out, sigs=[signal.SIGCHLD])
    add("sigpipe-ignored", P, out, sigs=[signal.SIGPIPE, signal.SIGTERM, signal.SIGINT])
    add("sigpipe-ignored-driver-pipe", {"tbls-driver-foodb": sh("yes | head -c 1 >/dev/null; cat <<'X'\n{\"name\":\"ok\"}\nX")}, out, sigs=[signal.SIGPIPE])
    add("block-all", P, out, block=list(range(1, 32)))
    add("stdin-closed", P, out, closefd=[0])
    add("stderr-closed", P, out, closefd=[2])
    add("extra-fd-inherited", P, out, extra_fd=True)
    # env
    many = [("V%d=%d" % (i, i)).encode() for i in range(1500)]
    add("env-1500", P, out, env_extra=many)
    add("env-nonutf8-name", P, out, env_extra=[b"\xff\xfe=1", b"A\xff=2"])
    add("env-path-dup", P, out, env_extra=[b"PATH=/nonexistent"])
    add("debug-0", G, out, env_extra=[b"DEBUG=0"])
    add("debug-empty", G, out, env_extra=[b"DEBUG="])
    add("debug-yes", G, out, env_extra=[b"DEBUG=yes"])
    add("godebug-execerrdot1-rel", P, out, env_extra=[b"GODEBUG=execerrdot=1"], path=".:" + base_path, cwd_in_bin=True)
    add("godebug-execerrdot0-abs", P, out, env_extra=[b"GODEBUG=execerrdot=0"])
    # commands
    add("diff-two-drivers-second-missing", G, ["diff", "foodb://x", "bardb://y"])
    add("diff-two-drivers-different", {"tbls-driver-foodb": GOOD, "tbls-driver-bardb": emit(b'{"name":"bar","tables":[{"name":"users","type":"TABLE","columns":[]}]}')}, ["diff", "foodb://x", "bardb://y"])
    add("doc-with-er", G, ["doc", "foodb://x", "out"])
    add("doc-er-format-mermaid", G, ["doc", "foodb://x", "out", "--er-format", "mermaid"])
    add("out-xlsx", G, ["out", "foodb://x", "-t", "xlsx", "-o", "o.xlsx"])
    add("out-svg", G, ["out", "foodb://x", "-t", "svg"])
    add("ls-pattern", G, ["ls", "-l", "--dsn", "foodb://x", "u*"])
    add("ls-pattern-notfound", G, ["ls", "--dsn", "foodb://x", "zz*", "q ü"])
    add("lint-config-fail", G, ["lint", "foodb://x"], config="lint:\n  requireColumnComment:\n    enabled: true\n  requireTableComment:\n    enabled: true\n")
    add("coverage-format-json", G, ["coverage", "foodb://x", "--format", "json"])
    add("stdout-devfull", G, ["ls", "--dsn", "foodb://x"], stdout_file="/dev/full")
    add("sig-ign-34-35-64", P, out, sigs=[34, 35, 64, signal.SIGPROF, signal.SIGWINCH, signal.SIGURG, signal.SIGCONT, signal.SIGTTOU])
    add("sig-ign-all-catchable", P, out, sigs=[s for s in range(1, 65) if s not in (9, 19, 32, 33)])
    add("sig-block-rt", P, out, block=[34, 35, 50, 64, 32, 33])
    add("external-subcmd-driver-fails", {"tbls-driver-foodb": sh("echo DRV >&2; exit 2"), "tbls-show": sh('echo "dsn=$TBLS_DSN schema=$TBLS_SCHEMA"')}, ["show", "--dsn", "foodb://x"])
    add("external-subcmd-driver-fails-initlog", {"tbls-driver-foodb": sh("echo DRV >&2; exit 2"), "tbls-show": sh('echo "dsn=$TBLS_DSN"')}, ["show", "--dsn", "foodb://x"], env_extra=[b"DATABRICKS_LOG_LEVEL=info"], mask_time=True)
    add("ls-initlog-ok", {"tbls-driver-foodb": GOOD.replace("#!/bin/sh\n", "#!/bin/sh\necho DRV >&2\n")}, ["ls", "--dsn", "foodb://x"], env_extra=[b"DATABRICKS_LOG_LEVEL=trace"], mask_time=True)
    return c

def write_drivers(bindir, drivers, hugefile):
    os.makedirs(bindir, exist_ok=True)
    for name, spec in drivers.items():
        p = os.path.join(bindir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if isinstance(spec, tuple) and spec[0] == "@symlink":
            os.symlink(spec[1], p); continue
        if isinstance(spec, tuple) and spec[0] == "@copy":
            shutil.copy(spec[1], p); os.chmod(p, 0o755); continue
        content, mode = (spec if isinstance(spec, tuple) else (spec, 0o755))
        with open(p, "w") as f:
            f.write(content.replace("HUGEFILE", hugefile))
        os.chmod(p, mode)

def snapshot(d):
    out = {}
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, d)
            if rel.split("/")[0] in ("bin", "bin2", "b i n", "ビン") or rel == ".tbls.yml" or rel.startswith("fallback"):
                continue
            if os.path.islink(p): continue
            with open(p, "rb") as fh:
                data = fh.read()
            if rel.endswith(".xlsx"):
                data = len(data)  # zip timestamps
            out[rel] = data
    return out

def run_one(case, binary, workdir, flog):
    if os.path.exists(workdir):
        shutil.rmtree(workdir)
    os.makedirs(workdir)
    bname = case.get("bindir_name", "bin")
    bindir = os.path.join(workdir, bname)
    bin2 = os.path.join(workdir, "bin2")
    os.makedirs(bin2, exist_ok=True)
    write_drivers(bindir, case["drivers"], "")
    if "config" in case:
        with open(os.path.join(workdir, ".tbls.yml"), "w") as f:
            f.write(case["config"])
    cwd = bindir if case.get("cwd_in_bin") else workdir
    path = case.get("path", "BIN")
    env = [b"HOME=/root", b"LANG=C.UTF-8", b"RUST_ANYTHING_FALLBACK_LOG=" + flog.encode()]
    if path == "BIN":
        env.insert(0, ("PATH=" + bindir + ":" + base_path).encode())
    elif path is not None:
        env.insert(0, ("PATH=" + path.replace("BIN2", bin2).replace("BIN", bindir)).encode())
    env += case.get("env_extra", [])
    argv = [binary] + case["argv"]
    envfile = os.path.join(workdir, "..", "w.env")
    with open(envfile, "wb") as f:
        f.write(b"\0".join(env) + b"\0")
    sigs = case.get("sigs", []); block = case.get("block", []); closefd = case.get("closefd", [])
    def pre():
        for s in sigs:
            signal.signal(s, signal.SIG_IGN)
        if block:
            signal.pthread_sigmask(signal.SIG_BLOCK, block)
        for fd in closefd:
            os.close(fd)
    kw = {}
    if case.get("extra_fd"):
        fd = os.open("/etc/hostname", os.O_RDONLY)
        os.dup2(fd, 7, inheritable=True); os.close(fd)
        kw["pass_fds"] = (7,)
    stdout = subprocess.PIPE
    if case.get("stdout_file"):
        stdout = open(case["stdout_file"], "wb")
    p = subprocess.run([LAUNCH, envfile] + argv, cwd=cwd, stdout=stdout, stderr=subprocess.PIPE,
                       stdin=subprocess.DEVNULL, timeout=120, preexec_fn=pre, restore_signals=False, **kw)
    if case.get("extra_fd"):
        os.close(7)
    if case.get("stdout_file"):
        stdout.close()
    declined = os.path.exists(flog) and os.path.getsize(flog) > 0
    reason = open(flog, "rb").read()[:300] if declined else b""
    if os.path.exists(flog):
        os.remove(flog)
    for f in os.listdir(CORE):
        os.remove(os.path.join(CORE, f))
    return p.returncode, p.stdout, p.stderr, snapshot(workdir), declined, reason

LAUNCH = os.path.join(S, "launchbin")
res = {"identical": 0, "declined": 0, "mismatched": 0}
for case in cases():
    if case.get("skip"): continue
    if only and only not in case["name"]: continue
    flog = os.path.join(S, "fallback.log")
    work = os.path.join(S, "w")
    g = run_one(case, E.GO, work, flog)
    r = run_one(case, E.RUST, work, flog)
    if case.get("mask_time"):
        import re
        m = lambda b: re.sub(rb'"time":"[^"]*"', b'"time":"T"', b)
        g = (g[0], g[1], m(g[2])) + g[3:]; r = (r[0], r[1], m(r[2])) + r[3:]
    same = g[:4] == r[:4]
    status = "declined" if r[4] else ("identical" if same else "mismatched")
    res[status] += 1
    print(f"{status:10} {case['name']} (exit {g[0]}) {r[5][:200]!r}" if r[4] else f"{status:10} {case['name']} (exit {g[0]})")
    if not same:
        for i, what in enumerate(["exit", "stdout", "stderr", "files"]):
            if g[i] != r[i]:
                gs = g[i] if not isinstance(g[i], dict) else {k: (v if isinstance(v, int) else v[:80]) for k, v in g[i].items()}
                rs = r[i] if not isinstance(r[i], dict) else {k: (v if isinstance(v, int) else v[:80]) for k, v in r[i].items()}
                print(f"   {what}: go={str(gs)[:600]}\n   {' '*len(what)}  rs={str(rs)[:600]}")
print(json.dumps(res))
