"""Wave 11 integration-pass differential probe: the Rust front door against Go `./tbls` on the
sites the integration pass closed (formerly declined to Go or answered differently).

usage: python3 -I w11_int_probe.py <go tbls> <rust tbls> <work dir> [--live]

Families:
- `sqbytes-*`: a SQLite file name holding a byte that is not UTF-8 (`sq:<dir>/a%FF.db`), in
  `out -t json|yaml|md` and a new file created by the open (formerly a stop in cmd-rs and
  datasource-rs);
- `extdrv-*`: a `tbls-driver-*` found in a PATH directory whose name is not UTF-8 (formerly a
  stop in datasource-rs): runs, not executable, exit status;
- `sfcache-*`: gosnowflake's package init, which Go runs in every command (`$HOME/.cache/snowflake`
  0700, XDG, an unusable `SF_TEMPORARY_CREDENTIAL_CACHE_DIR` and its slog WARN line): a deliberate
  ADR-019 deviation outside the Snowflake driver, so Go's result is compared with those side
  effects removed (`adr019`, applied to every case): the Rust side must create no cache
  directory and print no WARN line;
- `nonnil-*`: nil versus empty `Tables`/`Relations`/column relations in a user template
  (drivers' `[]*T{}`, JSON `[]`/missing, `excludeTableFromSchema`);
- `--live` adds `dsnbytes-*` against the docker-compose databases: `%FF` in MySQL, SQL Server,
  ClickHouse and PostgreSQL DSNs (Go's bytes on the wire).

stdout, stderr (slog times normalised), the exit code and the files left are compared; the
Rust side runs with `TBLS_RUST_NO_FALLBACK=1` (no Go behind it).
"""

import os
import re
import shutil
import sqlite3
import subprocess
import sys

GO, RS, WORK = (os.path.abspath(a) for a in sys.argv[1:4])
LIVE = "--live" in sys.argv[4:]
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../../.."))
DB = os.path.join(REPO, "rust/app-cases/files/testdata/testdb.sqlite3")
TIME = re.compile(rb"time=\d{4}-\d\d-\d\dT[0-9:.]+(Z|[+-]\d\d:\d\d)")


def snapshot(d):
    out = {}
    for root, dirs, files in os.walk(d.encode()):
        for n in dirs + files:
            p = os.path.join(root, n)
            st = os.lstat(p)
            data = b""
            if os.path.isfile(p) and not n.endswith(b".tmpl"):
                with open(p, "rb") as f:
                    data = f.read()
            out[os.path.relpath(p, d.encode())] = (oct(st.st_mode & 0o7777), data)
    return out


def run(bin_, args, cwd, env):
    e = {"PATH": "/usr/bin:/bin", "TZ": "UTC"}
    e.update(env)
    if bin_ == RS:
        e["TBLS_RUST_NO_FALLBACK"] = "1"
    p = subprocess.run([bin_] + args, cwd=cwd, env=e, capture_output=True, timeout=120)
    return p.returncode, p.stdout, TIME.sub(b"time=T", p.stderr)


SF_WARN = re.compile(rb"[^\n]*SF_TEMPORARY_CREDENTIAL_CACHE_DIR is set but unusable[^\n]*\n")


def adr019(res):
    """Go's result without gosnowflake's package-init side effects (ADR-019): the slog WARN
    line and the cache directories (`.cache`, `.../snowflake`) it creates."""
    code, out, err, snap = res
    keep = {f: v for f, v in snap.items()
            if not any(c in (b".cache", b"snowflake") for c in f.split(b"/"))}
    return code, out, SF_WARN.sub(b"", err), keep


def case(name, setup, args, env=None, go_filter=adr019):
    """`setup(dir)` prepares a fresh directory; `args`/`env` may be callables of it;
    `go_filter` maps Go's result before the comparison (documented deviations only: by
    default ADR-019's gosnowflake package init, which Go runs in every command)."""
    res = []
    # Both run in the same directory (paths appear in outputs), one after the other.
    for b in (GO, RS):
        d = os.path.join(WORK, name)
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        setup(d)
        a = args(d) if callable(args) else args
        e = env(d) if callable(env) else (env or {})
        code, out, err = run(b, a, d, e)
        res.append((code, out, err, snapshot(d)))
    if go_filter:
        res[0] = go_filter(res[0])
    same = res[0] == res[1]
    print(("SAME   " if same else "DIFFER ") + name)
    if not same:
        for k, (g, r) in enumerate(zip(res[0], res[1])):
            if g != r and k == 3:
                for f in sorted(set(g) | set(r)):
                    if g.get(f) != r.get(f):
                        print("   file %r go=%r\n        rs=%r" % (f, str(g.get(f))[:300], str(r.get(f))[:300]))
            elif g != r:
                print("   field %d go=%r\n            rs=%r" % (k, str(g)[:400], str(r)[:400]))
    return same


def sq_setup(d):
    shutil.copy(DB, os.path.join(d.encode(), b"a\xff.db"))
    os.makedirs(os.path.join(d, "home"))


def ext_setup(d):
    bindir = os.path.join(d.encode(), b"bin\xff")
    os.makedirs(bindir)
    os.makedirs(os.path.join(d, "home"))
    body = (b"#!/bin/sh\nprintf '{\"name\":\"%s\",\"tables\":[{\"name\":\"t\",\"type\":\"TABLE\","
            b"\"columns\":[{\"name\":\"c\",\"type\":\"int\",\"nullable\":false}]}]}' \"$TBLS_DSN\"\n")
    for n, mode, text in ((b"zz", 0o755, body), (b"yy", 0o644, body), (b"xx", 0o755, b"#!/bin/sh\nexit 3\n")):
        p = os.path.join(bindir, b"tbls-driver-" + n)
        with open(p, "wb") as f:
            f.write(text)
        os.chmod(p, mode)


def home_setup(d):
    os.makedirs(os.path.join(d, "home"))
    open(os.path.join(d, "home", "file"), "w").close()


TMPL = ("T={{ if eq .Schema.Tables nil }}nil{{ else }}set{{ end }} R={{ if eq .Schema.Relations nil }}"
        "nil{{ else }}set{{ end }} {{ printf \"%#v\" .Schema.Relations }}{{ range .Schema.Tables }}"
        "{{ range .Columns }} C={{ if eq .ChildRelations nil }}nil{{ else }}set{{ end }}{{ end }}{{ end }}\n")


def nonnil_setup(dsn, exclude):
    def setup(d):
        os.makedirs(os.path.join(d, "home"))
        c = sqlite3.connect(os.path.join(d, "two.db"))
        c.execute("create table a(id int)")
        c.execute("create table b(id int)")
        c.commit()
        c.close()
        col = '{"name":"id","type":"int","nullable":false}'
        with open(os.path.join(d, "j1.json"), "w") as f:
            f.write('{"name":"j1","tables":[{"name":"a","type":"table","columns":[%s]}],"relations":[]}' % col)
        with open(os.path.join(d, "j2.json"), "w") as f:
            f.write('{"name":"j2","tables":[{"name":"a","type":"table","columns":[%s]}]}' % col)
        with open(os.path.join(d, "idx.tmpl"), "w") as f:
            f.write(TMPL)
        with open(os.path.join(d, "c.yml"), "w") as f:
            f.write("dsn: %s\ndocPath: out\ner:\n  skip: true\ntemplates:\n  md:\n    index: idx.tmpl\nexclude: %s\n"
                    % (dsn.replace("@", d), exclude))
    return setup


def main():
    os.makedirs(WORK, exist_ok=True)
    ok = 0
    n = 0
    home = lambda d: {"HOME": os.path.join(d, "home")}
    for fmt in ("json", "yaml", "md"):
        n += 1
        ok += case("sqbytes-%s" % fmt, sq_setup, lambda d, f=fmt: ["out", "-t", f, "sq:%s/a%%FF.db" % d], home)
    n += 1
    ok += case("sqbytes-new-file", sq_setup, lambda d: ["out", "-t", "json", "sq:%s/b%%FF.db" % d], home)
    for drv in ("zz", "yy", "xx"):
        n += 1
        ok += case("extdrv-%s" % drv, ext_setup, ["out", "-t", "json", drv + "://x"],
                   lambda d: dict(home(d), PATH=os.path.join(d.encode(), b"bin\xff").decode("utf-8", "surrogateescape") + ":/usr/bin:/bin"))
    sf = {
        "home": lambda d: home(d),
        "xdg": lambda d: dict(home(d), XDG_CACHE_HOME=os.path.join(d, "home", "xdg")),
        "sfdir-missing": lambda d: dict(home(d), SF_TEMPORARY_CREDENTIAL_CACHE_DIR=os.path.join(d, "nope")),
        "sfdir-file": lambda d: dict(home(d), SF_TEMPORARY_CREDENTIAL_CACHE_DIR=os.path.join(d, "home", "file")),
        "sfdir-file-dbx": lambda d: dict(home(d), DATABRICKS_LOG_LEVEL="debug",
                                         SF_TEMPORARY_CREDENTIAL_CACHE_DIR=os.path.join(d, "home", "file")),
    }
    for k, env in sf.items():
        n += 1
        ok += case("sfcache-" + k, home_setup, ["version"], env)
    for dsn in ("sq://@/two.db", "json://@/j1.json", "json://@/j2.json"):
        for ex in ("[zz]", "[b]", "[a, b]"):
            n += 1
            label = "nonnil-%s-%s" % (dsn.split("/")[-1], ex.strip("[]").replace(", ", ""))
            ok += case(label, nonnil_setup(dsn, ex), ["doc", "-c", "c.yml"], home)
    if LIVE:
        for dsn in ("my://root:mypass@localhost:33308/testdb%FF",
                    "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb%FF",
                    "pg://postgres:pgpass@localhost:55413/testdb%FF?sslmode=disable",
                    "pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable&application_name=a%FFb"):
            n += 1
            ok += case("dsnbytes-" + dsn.split(":")[0] + str(n), lambda d: os.makedirs(os.path.join(d, "home")),
                       ["out", "-t", "json", dsn], home)
    print("cases: %d, identical: %d, differ: %d" % (n, ok, n - ok))
    sys.exit(0 if ok == n else 1)


if __name__ == "__main__":
    main()
