"""Wave 11 P1 differential probe: the Rust front door against Go `./tbls` on the paths that
declined to Go before wave 11 (non-UTF-8 argv/env/working directory, `__complete` and `--when`
with bytes, real U+10FF80..U+10FFFF text, `${VAR}` expansion of bytes and byte slicing,
`DATABRICKS_LOG_LEVEL` on a terminal and with an unreadable zone, `ls`/`lint`/`coverage`/
`out`/`doc`/`diff` over a SQLite schema holding text that is not UTF-8 (ADR-018), `--table`
patterns of bytes on such a schema, `diff` and `out -t config` with byte paths, write errors
past RLIMIT_FSIZE).

usage: python3 -I w11_p1_probe.py <go tbls> <rust tbls> <work dir> [<filter>]

Each case runs in a fresh copy of a template directory (sample schemas and the SQLite
databases of drivers-sqlite-rs/tests/probes/bytes_dbs.py); stdout, stderr, the exit code and
the files left in the directory are compared. Go's local time stamps are normalised.
"""

import os
import re
import resource
import shutil
import subprocess
import sys

GO, RS, WORK = sys.argv[1], sys.argv[2], sys.argv[3]
FILTER = sys.argv[4] if len(sys.argv) > 4 else ""
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../../.."))
FILES = os.path.join(REPO, "rust/app-cases/files")
TEMPLATE = os.path.join(WORK, "template")

U = "\U0010ff80".encode()  # a real character of the escape range
V = "\U0010ffff".encode()


def setup_template():
    if os.path.isdir(TEMPLATE):
        return
    os.makedirs(TEMPLATE)
    shutil.copy(os.path.join(FILES, "sample/postgres/schema.json"), os.path.join(TEMPLATE, "pg.json"))
    shutil.copy(os.path.join(FILES, "testdata/testdb.sqlite3"), os.path.join(TEMPLATE, "t.db"))
    dbs = os.path.join(TEMPLATE, "dbs")
    os.makedirs(dbs)
    subprocess.run(
        [sys.executable, "-I", os.path.join(REPO, "rust/drivers-sqlite-rs/tests/probes/bytes_dbs.py"), dbs],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    # A json schema whose names hold a real U+10FF80 / U+10FFFF.
    with open(os.path.join(TEMPLATE, "pg.json"), "rb") as f:
        pg = f.read()
    with open(os.path.join(TEMPLATE, "real.json"), "wb") as f:
        f.write(pg.replace(b'"users"', b'"us' + U + b'ers"').replace(b'"posts"', b'"po' + V + b'sts"'))
    os.makedirs(os.path.join(TEMPLATE.encode(), b"d\xff"), exist_ok=True)
    os.makedirs(os.path.join(TEMPLATE.encode(), b"caf\xe9"), exist_ok=True)
    shutil.copy(os.path.join(TEMPLATE, "pg.json"), os.path.join(TEMPLATE.encode(), b"caf\xe9/s\xff.json"))
    with open(os.path.join(TEMPLATE, "cfg.yml"), "w") as f:
        f.write("dsn: json://pg.json\nname: ${NAME}\ndesc: \"${DESC:1:3}\"\ndocPath: ${DOC}\n")


def snapshot(d):
    out = {}
    for root, _, files in os.walk(d.encode()):
        for n in files:
            p = os.path.join(root, n)
            with open(p, "rb") as f:
                out[os.path.relpath(p, d.encode())] = f.read()
    return out


TIME = [
    (re.compile(rb'"time":"[^"]*"'), b'"time":"T"'),
    (re.compile(rb"\d{1,2}:\d\d[AP]M"), b"H:MMXM"),
]


def norm(b):
    for r, s in TIME:
        b = r.sub(s, b)
    return b


def run(binary, argv, env, cwd, pty, fsize):
    e = {k.encode(): v.encode() for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR")}
    e[b"PWD"] = os.fsencode(cwd)
    e.update(env)

    def pre():
        if fsize is not None:
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))

    if pty:
        # script(1) gives the command a terminal for stdout; stderr goes to a file.
        errf = os.path.join(WORK, "stderr.txt")
        q = lambda a: b"'" + a.replace(b"'", b"'\\''") + b"'"
        cmd = b" ".join(q(a) for a in [binary.encode()] + argv) + b" 2>" + q(errf.encode())
        p = subprocess.run([b"script", b"-qec", cmd, b"/dev/null"], env=e, cwd=cwd,
                           capture_output=True, preexec_fn=pre, stdin=subprocess.DEVNULL)
        with open(errf, "rb") as f:
            err = f.read()
        return p.returncode, p.stdout, err
    p = subprocess.run([binary.encode()] + argv, env=e, cwd=cwd, capture_output=True,
                       preexec_fn=pre, stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout, p.stderr


def case(name, argv, env=None, fsize=None, cwd_sub=None, pty=False):
    if FILTER and FILTER not in name:
        return None
    results = []
    for binary in (GO, RS):
        if binary == RS:
            # No fallback to Go: a stop is an internal error (the exit `app lift` keeps).
            env = dict(env or {})
            env[b"TBLS_RUST_NO_FALLBACK"] = b"1"
        d = os.path.join(WORK, "run")
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(TEMPLATE, d, symlinks=True)
        cwd = d if cwd_sub is None else os.path.join(d.encode(), cwd_sub).decode("utf-8", "surrogateescape")
        before = snapshot(d)
        code, out, err = run(binary, argv, env or {}, cwd, pty, fsize)
        after = snapshot(d)
        changed = {k: v for k, v in after.items() if before.get(k) != v}
        results.append((code, norm(out), norm(err), changed))
    ok = results[0] == results[1]
    if not ok:
        print(f"DIFF {name}: go={results[0][:3]!r}\n            rs={results[1][:3]!r}")
        if results[0][3] != results[1][3]:
            print(f"     files go={sorted(results[0][3])} rs={sorted(results[1][3])}")
    return ok


def cases():
    B = b"\xff"
    db = b"sq://dbs/"  # filled below
    yield case("golog-json", [b"version"], {b"DATABRICKS_LOG_LEVEL": b"debug", b"TZ": b"Asia/Tokyo"})
    yield case("golog-badzone", [b"version"], {b"DATABRICKS_LOG_LEVEL": b"x\xff", b"TZ": b"No/Such_Zone"})
    yield case("golog-tzfile", [b"version"], {b"DATABRICKS_LOG_LEVEL": b"info", b"TZ": b":/nonexistent"})
    yield case("golog-console", [b"version"], {b"DATABRICKS_LOG_LEVEL": b"trace"}, pty=True)
    yield case("golog-console-nocolor", [b"version"], {b"DATABRICKS_LOG_LEVEL": b"oops", b"NO_COLOR": b"1"}, pty=True)
    yield case("golog-console-tz", [b"ls", b"--dsn", b"json://pg.json"],
               {b"DATABRICKS_LOG_LEVEL": b"-5", b"TZ": b"America/New_York"}, pty=True)
    # __complete with bytes
    yield case("complete-prefix", [b"__complete", b"d" + B])
    yield case("complete-flag", [b"__complete", b"ls", b"-" + B + b"=v"])
    yield case("complete-long", [b"__complete", b"out", b"--t" + B])
    yield case("complete-value", [b"__complete", b"out", b"--format", B])
    yield case("complete-badflag", [b"__complete", b"ls", b"--x" + B, b""])
    yield case("complete-real", [b"__complete", b"d" + U])
    yield case("complete-root-ext", [b"__complete", B, b""])
    # --when with bytes
    yield case("when-root", [b"--when", b'"' + B + b'" == "' + B + b'"', b"version"])
    yield case("when-ls-true", [b"ls", b"--dsn", b"json://pg.json", b"--when", b'"a' + B + b'" != ""'])
    yield case("when-ls-false", [b"ls", b"--dsn", b"json://pg.json", b"--when", b'len("' + B + b'") == 2'])
    yield case("when-err", [b"ls", b"--dsn", b"json://pg.json", b"--when", b"$x" + B + b" +"])
    yield case("when-env", [b"ls", b"--dsn", b"json://pg.json", b"--when", b'$E == "a\xffb"'], {b"E": b"a\xffb"})
    yield case("when-real", [b"out", b"--dsn", b"json://pg.json", b"--when", b'"' + U + b'" == "' + U + b'"'])
    # real escape-range characters in arguments and environment
    yield case("real-arg-dsn", [b"ls", b"--dsn", b"json://x" + U + b".json"])
    yield case("real-env-dsn", [b"ls"], {b"TBLS_DSN": b"json://n" + V + b".json"})
    yield case("real-table", [b"ls", b"--dsn", b"json://real.json", b"--table", b"us" + U + b"ers"])
    yield case("real-schema-ls", [b"ls", b"--dsn", b"json://real.json", b"-l"])
    yield case("real-out-bytesarg", [b"out", b"json://real.json", b"-t", b"md", b"--table", b"po" + V + b"sts", b"--dsn", b"json://x" + B])
    # non-UTF-8 config, env expansion and byte slicing
    yield case("cfg-env-bytes", [b"out", b"-c", b"cfg.yml", b"-t", b"config"], {b"NAME": b"n\xff", b"DESC": b"\xe6\x97\xa5\xe6\x9c\xac", b"DOC": b"d\xff"})
    yield case("cfg-env-cut", [b"out", b"-c", b"cfg.yml", b"-t", b"yaml"], {b"NAME": b"nm", b"DESC": b"a\xc3\xa9b", b"DOC": b"doc"})
    yield case("cfg-env-real", [b"out", b"-c", b"cfg.yml", b"-t", b"config"], {b"NAME": U, b"DESC": b"xyz", b"DOC": b"doc"})
    # json:// and doc paths of bytes
    yield case("json-bytes-ls", [b"ls", b"--dsn", b"json://caf\xe9/s\xff.json"])
    yield case("diff-bytes", [b"diff", b"json://caf\xe9/s\xff.json", b"json://pg.json"])
    yield case("diff-bytes-docpath", [b"diff", b"json://pg.json", b"d\xff"])
    yield case("out-config-bytes", [b"out", b"json://caf\xe9/s\xff.json", b"-t", b"config"])
    yield case("doc-bytes", [b"doc", b"json://pg.json", b"o\xff", b"--er-format", b"mermaid"])
    yield case("doc-real-schema", [b"doc", b"json://real.json", b"o" + B, b"--er-format", b"mermaid"])
    yield case("docpath-json-text", [b"out", b"-t", b"json"], {b"TBLS_DSN": b"json://pg.json", b"TBLS_DOC_PATH": b"{\xff"})
    # cwd that is not UTF-8
    yield case("cwd-bytes", [b"ls", b"--dsn", b"json://../pg.json"], cwd_sub=b"caf\xe9")
    yield case("cwd-bytes-doc", [b"doc", b"json://../pg.json", b"--er-format", b"mermaid"], cwd_sub=b"caf\xe9")
    # ADR-018: SQLite text that is not UTF-8
    for f in sorted(os.listdir(os.path.join(TEMPLATE, "dbs"))):
        dsn = b"sq://dbs/" + f.encode()
        yield case(f"sqlite-ls-{f}", [b"ls", b"--dsn", dsn])
        yield case(f"sqlite-ls-l-{f}", [b"ls", b"-l", b"--dsn", dsn])
        yield case(f"sqlite-lint-{f}", [b"lint", dsn])
        yield case(f"sqlite-coverage-{f}", [b"coverage", dsn])
        yield case(f"sqlite-coverage-json-{f}", [b"coverage", dsn, b"-t", b"json"])
        yield case(f"sqlite-out-{f}", [b"out", dsn])
        yield case(f"sqlite-table-{f}", [b"out", dsn, b"-t", b"md", b"--table", b"t\xff"])
        yield case(f"sqlite-table-glob-{f}", [b"ls", b"--dsn", dsn, b"--include", b"t?", b"--exclude", b"*\xe2*"])
        yield case(f"sqlite-ls-pattern-{f}", [b"ls", b"--dsn", dsn, b"u*"])
        yield case(f"sqlite-ls-pattern-bytes-{f}", [b"ls", b"--dsn", dsn, b"t\xff", b"?\xe2*"])
        yield case(f"sqlite-doc-{f}", [b"doc", dsn, b"o", b"--er-format", b"mermaid"])
        yield case(f"sqlite-diff-{f}", [b"diff", dsn, dsn])
    # A SQLite path that is not UTF-8 (drivers-sqlite-rs opens the name's UTF-8: Go answers
    # until it opens Go's bytes, see the P1 ledger).
    yield case("sqlite-bytes-path", [b"ls", b"--dsn", b"sq://caf\xe9/none.db"])
    # write errors past RLIMIT_FSIZE (EFBIG as an ordinary write error)
    yield case("fsize-out-json", [b"out", b"json://pg.json", b"-o", b"o.json"], fsize=1000)
    yield case("fsize-out-xlsx", [b"out", b"json://pg.json", b"-t", b"xlsx", b"-o", b"o.xlsx"], fsize=2000)
    yield case("fsize-doc", [b"doc", b"json://pg.json", b"out", b"--er-format", b"mermaid"], fsize=3000)


def main():
    setup_template()
    n = bad = 0
    for r in cases():
        if r is None:
            continue
        n += 1
        bad += not r
    print(f"{n} cases, {n - bad} identical, {bad} different")
    sys.exit(1 if bad else 0)


main()
