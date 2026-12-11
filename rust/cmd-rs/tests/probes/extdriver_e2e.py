#!/usr/bin/env python3
"""External database drivers (tbls-driver-<scheme>) end to end: Go ./tbls vs the Rust front
door, byte for byte (stdout, stderr, exit code, files written by `doc`).

Usage: extdriver_e2e.py <scratch dir> [case-name-substring]

Each case gets fresh scratch directories (one per binary); scripted drivers are written into
<dir>/bin. Runs start through `launch` (launch.go.txt: exec with a raw envp, so duplicate
entries and entries without `=` reach both binaries unchanged) or, for the signal cases,
straight from Python with ignored/blocked signals set before exec. A Rust run that fell back
to Go (RUST_ANYTHING_FALLBACK_LOG) counts as declined, not as identical.
"""
import base64
import json
import os
import re
import shutil
import signal
import subprocess
import sys

ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls"
RUST = os.environ.get("RUST_TBLS", f"{ROOT}/rust/app/target/debug/tbls")

PROBE = r"""#!/bin/sh
# Reports what the driver saw as table comments (base64 where the text is arbitrary).
b() { base64 -w0; }
argv0=$(printf %s "$0" | b)
stdin=$(cat | b)
envb=$(b < /proc/$$/environ)
sig=$(grep -E '^Sig(Ign|Blk|Pnd)' /proc/$$/status | tr '\t\n' '  ')
fds=$(ls /proc/$$/fd | tr '\n' ' ')
fd0=$(readlink /proc/$$/fd/0)
fd2=$(readlink /proc/$$/fd/2 | sed 's/[0-9]//g')
args=$(printf '%s|' "$@" | b)
cwd=$(pwd | b)
echo "probe stderr" >&2
cat <<EOF
{"name":"probe","tables":[
 {"name":"argv0","type":"TABLE","comment":"$argv0","columns":[{"name":"c","type":"int","nullable":false}]},
 {"name":"stdin","type":"TABLE","comment":"$stdin","columns":[]},
 {"name":"env","type":"TABLE","comment":"$envb","columns":[]},
 {"name":"sig","type":"TABLE","comment":"$sig","columns":[]},
 {"name":"fds","type":"TABLE","comment":"$fds $fd0 $fd2","columns":[]},
 {"name":"args","type":"TABLE","comment":"$args","columns":[]},
 {"name":"cwd","type":"TABLE","comment":"$cwd","columns":[]}
]}
EOF
"""

GOOD = """#!/bin/sh
cat <<'EOF'
{"name":"foodb","desc":"from a driver","tables":[
 {"name":"users","type":"TABLE","comment":"Users\\nsecond line","columns":[
   {"name":"id","type":"integer","nullable":false,"comment":"PK"},
   {"name":"name","type":"text","nullable":true,"default":"'x'"}],
  "indexes":[{"name":"pk","def":"PRIMARY KEY (id)","table":"users","columns":["id"]}],
  "constraints":[{"name":"pk","type":"PRIMARY KEY","def":"PRIMARY KEY (id)","table":"users","columns":["id"]}]},
 {"name":"posts","type":"TABLE","comment":"","columns":[
   {"name":"id","type":"integer","nullable":false},
   {"name":"user_id","type":"integer","nullable":false}]}],
 "relations":[{"table":"posts","columns":["user_id"],"parent_table":"users","parent_columns":["id"],"cardinality":"zero_or_more","parent_cardinality":"exactly_one","def":"FOREIGN KEY (user_id) REFERENCES users(id)"}],
 "driver":{"name":"foodb","database_version":"1.0"}}
EOF
"""


def sh(body):
    return "#!/bin/sh\n" + body + "\n"


def emit(data):
    """A driver printing `data` (bytes) on stdout."""
    return sh("printf '%s' '" + base64.b64encode(data).decode() + "' | base64 -d")


def huge(n):
    tables = ",".join(
        '{"name":"t%d","type":"TABLE","comment":"c%d","columns":[%s]}'
        % (i, i, ",".join('{"name":"c%d","type":"int","nullable":true}' % j for j in range(20)))
        for i in range(n)
    )
    return ('{"name":"huge","tables":[' + tables + "]}").encode()


def cases(base_path):
    c = []

    def add(name, drivers, argv, **kw):
        c.append(dict(name=name, drivers=drivers, argv=argv, **kw))

    out = ["out", "foodb://u:p@h:1/db?x=1", "-t", "json"]
    add("probe-out-json", {"tbls-driver-foodb": PROBE}, out)
    add("probe-tbls-dsn-preset", {"tbls-driver-foodb": PROBE}, out,
        env_extra=[b"TBLS_DSN=old", b"A=1"])
    add("probe-env-dups-noeq", {"tbls-driver-foodb": PROBE}, out,
        env_extra=[b"DUP=1", b"NOEQ", b"DUP=2", b"=weird=1", b"=other=2", b"", b"Z=\xff\xfe"])
    add("probe-relative-path-with-slash", {"tbls-driver-foodb": PROBE}, out,
        path="bin:" + base_path, cwd_bin_parent=True)
    add("probe-dot-path", {"tbls-driver-foodb": PROBE}, out,
        path=".:" + base_path, cwd_in_bin=True)
    add("probe-empty-path-entry", {"tbls-driver-foodb": PROBE}, out,
        path=":" + base_path, cwd_in_bin=True)
    add("probe-signals", {"tbls-driver-foodb": PROBE}, out, signals=True)
    add("probe-uppercase-scheme", {"tbls-driver-foodb": PROBE},
        ["out", "FooDB://x", "-t", "json"])
    add("probe-plus-scheme", {"tbls-driver-my+db": PROBE}, ["out", "my+db://x", "-t", "json"])
    add("probe-opaque", {"tbls-driver-foodb": PROBE}, ["out", "foodb:opaque?q", "-t", "json"])
    add("probe-config-dsn", {"tbls-driver-foodb": PROBE}, ["out", "-t", "json"],
        config="dsn: foodb://from-config/db\n")
    for fmt in ["json", "yaml", "md", "dot", "plantuml", "mermaid", "config"]:
        add(f"good-out-{fmt}", {"tbls-driver-foodb": GOOD}, ["out", "foodb://x", "-t", fmt])
    add("good-ls", {"tbls-driver-foodb": GOOD}, ["ls", "--dsn", "foodb://x"])
    add("good-ls-l", {"tbls-driver-foodb": GOOD}, ["ls", "-l", "--dsn", "foodb://x"])
    add("good-lint", {"tbls-driver-foodb": GOOD}, ["lint", "foodb://x"])
    add("good-doc-without-er", {"tbls-driver-foodb": GOOD},
        ["doc", "--without-er", "foodb://x", "out"])
    add("good-diff-self", {"tbls-driver-foodb": GOOD}, ["diff", "foodb://x", "foodb://y"])
    add("good-diff-json", {"tbls-driver-foodb": GOOD},
        ["diff", "foodb://x", "json://" + ROOT + "/sample/sqlite/schema.json"])
    add("good-coverage", {"tbls-driver-foodb": GOOD}, ["coverage", "foodb://x"])
    add("good-external-subcommand", {"tbls-driver-foodb": GOOD,
                                     "tbls-show": sh('echo "dsn=$TBLS_DSN"; cat "$TBLS_SCHEMA" | head -c 300; echo')},
        ["show", "--dsn", "foodb://x"])
    add("good-stderr-noise", {"tbls-driver-foodb": GOOD.replace(
        "#!/bin/sh\n", "#!/bin/sh\necho before >&2\nhead -c 300000 /dev/zero | tr '\\0' 'e' >&2\necho >&2\n")},
        ["ls", "--dsn", "foodb://x"])
    add("good-grandchild-holds-stdout", {"tbls-driver-foodb": GOOD.replace(
        "#!/bin/sh\n", "#!/bin/sh\n(sleep 1; echo '' ) &\n")}, ["ls", "--dsn", "foodb://x"])
    add("huge-output", {"tbls-driver-foodb": sh("cat " + "HUGEFILE")}, ["ls", "--dsn", "foodb://x"],
        huge=True)
    # Failures.
    add("missing-driver", {}, out)
    add("not-executable", {"tbls-driver-foodb": (GOOD, 0o644)}, out)
    add("directory", {"tbls-driver-foodb/x": GOOD}, out)
    add("exec-only-for-others", {"tbls-driver-foodb": (GOOD, 0o701)}, out)
    add("no-shebang", {"tbls-driver-foodb": ("echo hi\n", 0o755)}, out)
    add("bad-interpreter", {"tbls-driver-foodb": ("#!/nonexistent/sh\necho hi\n", 0o755)}, out)
    add("empty-file", {"tbls-driver-foodb": ("", 0o755)}, out)
    for code in [1, 2, 3, 42, 127, 255]:
        add(f"exit-{code}", {"tbls-driver-foodb": sh(f"echo partial; echo oops >&2; exit {code}")}, out)
    for s in ["KILL", "TERM", "SEGV", "USR1", "ABRT", "HUP", "INT", "PIPE", "QUIT", "SYS", "RTMIN+6", "64"]:
        add(f"signal-{s}", {"tbls-driver-foodb": sh(f"echo partial; kill -s {s} $$ 2>/dev/null || kill -{s} $$; sleep 5")},
            out)
    bad = {
        "empty": b"",
        "spaces": b"  \n\t ",
        "open-brace": b"{",
        "array": b"[]",
        "null": b"null",
        "string": b'"x"',
        "name-number": b'{"name": 1}',
        "tables-object": b'{"tables": {}}',
        "garbage": b"hello",
        "trailing-garbage": b'{"name":"a"} trailing',
        "two-values": b'{"name":"a"}{"name":"b"}',
        "invalid-utf8": b'{"name":"\xff\xfe"}',
        "bad-escape": b'{"name":"\\q"}',
        "truncated-string": b'{"name":"abc',
        "deep": b"[" * 20000,
        "cardinality": b'{"name":"a","tables":[{"name":"t","type":"T","columns":[{"name":"c","type":"int","nullable":true}]}],"relations":[{"table":"t","columns":["c"],"parent_table":"t","parent_columns":["c"],"cardinality":"bogus"}]}',
        "relation-missing-table": b'{"name":"a","tables":[],"relations":[{"table":"t","columns":["c"],"parent_table":"t","parent_columns":["c"]}]}',
        "bom": b'\xef\xbb\xbf{"name":"a"}',
        "nul": b'{"name":"a\x00"}',
        "control-in-string": b'{"name":"a\x01"}',
        "number-overflow": b'{"name":"a","tables":[{"name":"t","columns":[{"name":"c","type":"int","nullable":true,"extra_def":1e999}]}]}',
    }
    for k, v in bad.items():
        add(f"bad-json-{k}", {"tbls-driver-foodb": emit(v)}, out)
    add("debug-env", {"tbls-driver-foodb": GOOD}, out, env_extra=[b"DEBUG=1"])
    add("godebug-unrelated", {"tbls-driver-foodb": PROBE}, out, env_extra=[b"GODEBUG=foo=1"])
    # D6: GODEBUG is ignored, so the expected answer is Go's with GODEBUG unset (exec.ErrDot:
    # the driver found in "." does not run), not Go's under execerrdot=0.
    add("godebug-execerrdot", {"tbls-driver-foodb": PROBE}, out,
        env_extra=[b"GODEBUG=execerrdot=0"], path=".:" + base_path, cwd_in_bin=True, d6=True)
    # os.Setenv by the first data source (aws_* parameter) is visible to the driver, in place.
    add("setenv-overlay-dynamodb", {"tbls-driver-foodb": PROBE},
        ["diff", "dynamodb://ap-northeast-1?aws_secret_access_key=dummy2", "foodb://x"],
        env_extra=[b"AWS_ENDPOINT_URL=http://localhost:18000", b"AWS_ACCESS_KEY_ID=dummy",
                   b"AWS_SECRET_ACCESS_KEY=dummy", b"AWS_DEFAULT_REGION=ap-northeast-1"])
    add("setenv-overlay-dynamodb-new-var", {"tbls-driver-foodb": PROBE},
        ["diff", "dynamodb://ap-northeast-1?aws_session_token=tok", "foodb://x"],
        env_extra=[b"AWS_ENDPOINT_URL=http://localhost:18000", b"AWS_ACCESS_KEY_ID=dummy",
                   b"AWS_SECRET_ACCESS_KEY=dummy", b"AWS_DEFAULT_REGION=ap-northeast-1"])
    add("url-parse-error", {"tbls-driver-foodb": GOOD}, ["out", "foodb://x y%zz", "-t", "json"])
    add("no-path", {"tbls-driver-foodb": GOOD}, out, path=None)
    # What Go's package init writes (databricks-sql-go, DATABRICKS_LOG_LEVEL) comes before the
    # driver's own stderr. The zerolog timestamps are masked.
    for lvl in ["debug", "bogus"]:
        add(f"init-log-before-driver-stderr-{lvl}", {"tbls-driver-foodb": sh("echo DRIVER >&2; exit 3")},
            out, env_extra=[b"DATABRICKS_LOG_LEVEL=" + lvl.encode()], mask_time=True)
    return c


def write_drivers(bindir, drivers, hugefile):
    os.makedirs(bindir, exist_ok=True)
    for name, spec in drivers.items():
        content, mode = (spec if isinstance(spec, tuple) else (spec, 0o755))
        p = os.path.join(bindir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content.replace("HUGEFILE", hugefile))
        os.chmod(p, mode)


def snapshot(d):
    out = {}
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, d)
            if rel.startswith("bin/") or rel == ".tbls.yml" or rel.startswith("fallback"):
                continue
            with open(p, "rb") as fh:
                out[rel] = fh.read()
    return out


def run_one(case, binary, workdir, base_path, hugefile, launch, flog):
    if os.path.exists(workdir):
        shutil.rmtree(workdir)
    os.makedirs(workdir)
    bindir = os.path.join(workdir, "bin")
    write_drivers(bindir, case["drivers"], hugefile)
    if "config" in case:
        with open(os.path.join(workdir, ".tbls.yml"), "w") as f:
            f.write(case["config"])
    cwd = bindir if case.get("cwd_in_bin") else workdir
    path = case.get("path", "BIN")
    # The same entries (and order) for both binaries, the fallback log included.
    env = [b"HOME=/root", b"LANG=C.UTF-8", b"RUST_ANYTHING_FALLBACK_LOG=" + flog.encode()]
    if path == "BIN":
        env.insert(0, ("PATH=" + bindir + ":" + base_path).encode())
    elif path is not None:
        env.insert(0, ("PATH=" + path).encode())
    env += case.get("env_extra", [])
    argv = [binary] + case["argv"]
    if case.get("signals"):
        def pre():
            signal.signal(signal.SIGQUIT, signal.SIG_IGN)
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            signal.signal(signal.SIGUSR2, signal.SIG_IGN)
            signal.signal(signal.SIGTSTP, signal.SIG_IGN)
            signal.signal(40, signal.SIG_IGN)
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1, 41})
        envd = {}
        for e in env:
            k, _, v = e.partition(b"=")
            envd[k] = v
        p = subprocess.run(argv, cwd=cwd, env=envd, capture_output=True, preexec_fn=pre,
                           stdin=subprocess.DEVNULL, timeout=120, restore_signals=False)
    else:
        envfile = os.path.join(workdir, "..", os.path.basename(workdir) + ".env")
        with open(envfile, "wb") as f:
            f.write(b"\0".join(env) + b"\0")
        p = subprocess.run([launch, envfile] + argv, cwd=cwd, capture_output=True,
                           stdin=subprocess.DEVNULL, timeout=120)
    declined = os.path.exists(flog) and os.path.getsize(flog) > 0
    if os.path.exists(flog):
        os.remove(flog)
    return p.returncode, p.stdout, p.stderr, snapshot(workdir), declined


def main():
    scratch = sys.argv[1]
    only = sys.argv[2] if len(sys.argv) > 2 else ""
    launch = os.path.join(scratch, "launchbin")
    base_path = "/usr/bin:/bin"
    hugefile = os.path.join(scratch, "huge.json")
    if not os.path.exists(hugefile):
        with open(hugefile, "wb") as f:
            f.write(huge(20000))
    results = {"identical": 0, "declined": 0, "mismatched": 0}
    for case in cases(base_path):
        if only and only not in case["name"]:
            continue
        flog = os.path.join(scratch, "fallback.log")
        # Same paths for both binaries (the probe reports cwd and argv0): run Go, move its
        # results away, then run Rust in the same directory.
        work = os.path.join(scratch, "w")
        gcase = case
        if case.get("d6"):
            gcase = dict(case, env_extra=[e for e in case.get("env_extra", []) if not e.startswith(b"GODEBUG=")])
        g = run_one(gcase, GO, work, base_path, hugefile, launch, flog)
        r = run_one(case, RUST, work, base_path, hugefile, launch, flog)
        if case.get("mask_time"):
            mask = lambda b: re.sub(rb'"time":"[^"]*"', b'"time":"T"', b)
            g = (g[0], g[1], mask(g[2])) + g[3:]
            r = (r[0], r[1], mask(r[2])) + r[3:]
        same = g[:4] == r[:4]
        status = "declined" if r[4] else ("identical" if same else "mismatched")
        if r[4] and not same:
            status = "declined"
        results[status] += 1
        print(f"{status:10} {case['name']}  (exit {g[0]})")
        if not same:
            for i, what in enumerate(["exit", "stdout", "stderr", "files"]):
                if g[i] != r[i]:
                    gs = g[i] if not isinstance(g[i], dict) else sorted(g[i])
                    rs = r[i] if not isinstance(r[i], dict) else sorted(r[i])
                    print(f"   {what}: go={str(gs)[:400]!s}\n   {' ' * len(what)}  rs={str(rs)[:400]!s}")
    print(json.dumps(results))


if __name__ == "__main__":
    main()
