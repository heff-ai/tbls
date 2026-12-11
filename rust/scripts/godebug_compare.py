#!/usr/bin/env python3
"""GODEBUG (ADR-027, D6) and resolver environment (ADR-021, D4): Go tbls against the front door.

Each case runs the Go build (TBLS_GO, default ./tbls; use the netgo release build) and the Rust
front door (TBLS_RS, default rust/app/target/debug/tbls) in its own fresh copy of
rust/app-cases/files with the same environment, and compares stdout, stderr, exit code and the
fallback log (RUST_ANYTHING_FALLBACK_LOG: a front door run that hands over to Go is DECLINED).
Databases up as for `rust-anything app replay`.

Expected classes (`dev` in a case):
  none        identical;
  stderr      approved deviation, stdout and exit code identical (Go's netdns debug lines,
              fips140=debug self-test lines: Go-internal diagnostics, D6);
  behaviour   approved deviation, everything may differ: Go acts on the setting (a runtime
              `fatal error: removed GODEBUG ...` or a `fips140` start-up panic, exit 2;
              `fips140=only` panics in non-approved crypto during database authentication;
              `execerrdot=0`/`urlstrictcolons=0` honoured), the port behaves as with
              GODEBUG unset (ADR-027).
A declined `fips140` case is expected (gohttp declines TLS in FIPS 140-3 mode, ADR-027).

Usage: python3 rust/scripts/godebug_compare.py [name-filter]. Exit status 1 when a case
differs outside its class, or a case other than fips140 declines.
"""
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FILES = os.path.join(REPO, "rust", "app-cases", "files")
GO = os.path.abspath(os.environ.get("TBLS_GO", os.path.join(REPO, "tbls")))
RS = os.path.abspath(os.environ.get("TBLS_RS", os.path.join(REPO, "rust", "app", "target", "debug", "tbls")))

C = []


def add(name, args, env=None, dev="none", **kw):
    C.append(dict(name=name, args=args, env=env or {}, dev=dev, **kw))


SQ = "sq://testdata/testdb.sqlite3"
DBS = [("pg", "pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable"),
       ("pg95", "pg://postgres:pgpass@localhost:55432/testdb?sslmode=disable"),
       ("my", "my://root:mypass@localhost:33308/testdb"),
       ("my56", "my://root:mypass@localhost:33306/testdb"),
       ("ms", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb"),
       ("msts", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/azuresqldb?TrustServerCertificate=true"),
       ("mongo", "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin"),
       ("ch", "clickhouse://default@localhost:9000/testdb")]
# Settings the port ignores and Go treats as no-ops for these runs (or not at all).
for g in ["netdns=go", "netdns=cgo", "netdns=cgo,netdns=go", "netedns0=0", "http2debug=2", "http2client=0",
          "execerrdot=0", "tlsmlkem=0", "tlssecpmlkem=0", "x509rsacrt=0", "urlstrictcolons=0", "panicnil=1",
          "fips140=off", "fips140=", ",,,", "=", "x", "asyncpreemptoff=1", "tlssha1=1", "rsa1024min=0"]:
    add(f"sq-{g}", ["out", "-t", "json", SQ], {"GODEBUG": g})
# Removed settings set to their old value: Go 1.27's runtime refuses to start (exit 2).
for g in ["x509sha1=1", "tlsrsakex=1", "tls3des=1", "tlsunsafeekm=1", "tlskyber=0", "gotypesalias=0"]:
    add(f"sq-{g}", ["out", "-t", "json", SQ], {"GODEBUG": g}, dev="behaviour")
# fips140: on/only change nothing without crypto; debug prints self-tests; unknown values panic.
for g in ["fips140=on", "fips140=only"]:
    add(f"sq-{g}", ["out", "-t", "json", SQ], {"GODEBUG": g})
    add(f"version-{g}", ["version"], {"GODEBUG": g})
add("sq-fips140=debug", ["out", "-t", "json", SQ], {"GODEBUG": "fips140=debug"}, dev="stderr")
add("version-fips140=debug", ["version"], {"GODEBUG": "fips140=debug"}, dev="stderr")
for g in ["fips140=bogus", "fips140=ON", "fips140=only=x"]:
    add(f"version-{g}", ["version"], {"GODEBUG": g}, dev="behaviour")
for nm, dsn in DBS:
    for g in ["netdns=cgo", "netedns0=0", "http2debug=2", "fips140=on"]:
        add(f"{nm}-{g}", ["out", "-t", "json", dsn], {"GODEBUG": g})
    add(f"{nm}-netdns=2", ["out", "-t", "json", dsn], {"GODEBUG": "netdns=2"}, dev="stderr")
    add(f"{nm}-fips140=debug", ["out", "-t", "json", dsn], {"GODEBUG": "fips140=debug"}, dev="stderr")
    add(f"{nm}-fips140=only", ["out", "-t", "json", dsn], {"GODEBUG": "fips140=only"}, dev="behaviour")
    add(f"{nm}-x509sha1=1", ["out", "-t", "json", dsn], {"GODEBUG": "x509sha1=1"}, dev="behaviour")
# Variables only glibc reads: the netgo build ignores them (the old cgo reference did not).
for k, v in [("LOCALDOMAIN", "example.com"), ("LOCALDOMAIN", ""), ("RES_OPTIONS", "ndots:5 attempts:1 timeout:1"),
             ("RES_OPTIONS", "inet6"), ("HOSTALIASES", "{w}/aliases")]:
    for nm, dsn in DBS[:5:2]:
        add(f"env-{k}={v}-{nm}", ["out", "-t", "json", dsn], {k: v}, files={"aliases": "localhost 127.0.0.1\n"})
for nm, dsn in [("pg", "pg://postgres:pgpass@mydbalias:55413/testdb?sslmode=disable"),
                ("my", "my://root:mypass@mydbalias:33308/testdb")]:
    add(f"hostaliases-only-{nm}", ["out", "-t", "json", dsn], {"HOSTALIASES": "{w}/aliases"},
        files={"aliases": "mydbalias localhost\n"})
# Named ports (Go's table, then /etc/services) and host forms.
for nm, dsn in [("my", "my://root:mypass@localhost:mysql/testdb"),
                ("pg", "pg://postgres:pgpass@localhost:postgresql/testdb?sslmode=disable"),
                ("ms", "ms://SA:MSSQLServer-Passw0rd@localhost:ms-sql-s/testdb"),
                ("ch", "clickhouse://default@localhost:http/testdb"),
                ("mongo", "mongodb://mongoadmin:secret@localhost:mongodb/test?authSource=admin"),
                ("pg-upper", "pg://postgres:pgpass@LOCALHOST:55413/testdb?sslmode=disable"),
                ("pg-dot", "pg://postgres:pgpass@localhost.:55413/testdb?sslmode=disable"),
                ("my-localdomain", "my://root:mypass@localhost.localdomain:33308/testdb"),
                ("pg-127.1", "pg://postgres:pgpass@127.1:55413/testdb?sslmode=disable"),
                ("my-hex", "my://root:mypass@0x7f000001:33308/testdb"),
                ("pg-percent", "pg://postgres:pgpass@local%25host:55413/testdb?sslmode=disable")]:
    add(f"host-{nm}", ["out", "-t", "json", dsn])
# urlstrictcolons (config-rs): Go 1.27's default; GODEBUG=urlstrictcolons=0 is ignored.
for u in ["http://u:p@h:1:2/x.yml", "https://h::1/x", "http://[::1]:1:2/", "http://h:1:/x", "http://a:b:c@h:1/x"]:
    add(f"colons-{u}", ["out", "-t", "json", u])
    add(f"colons-godebug-{u}", ["out", "-t", "json", u], {"GODEBUG": "urlstrictcolons=0"}, dev="behaviour")
# External subcommands and drivers: GODEBUG passed through unchanged; relative PATH entries.
SUB = '#!/bin/sh\necho "GODEBUG=[$GODEBUG] args=$*"\n'
DRV = '#!/bin/sh\necho \'{"name":"x","tables":[]}\'\necho "GODEBUG=[$GODEBUG]" >&2\n'
add("ext-sub-godebug", ["hello", "a", "b"], {"PATH": "{w}/bin:/usr/bin:/bin", "GODEBUG": "netdns=go,execerrdot=0"},
    files={"bin/tbls-hello": SUB})
add("ext-sub-reldir", ["hello"], {"PATH": "bin:/usr/bin:/bin"}, files={"bin/tbls-hello": SUB})
add("ext-sub-reldir-execerrdot0", ["hello"], {"PATH": "bin:/usr/bin:/bin", "GODEBUG": "execerrdot=0"},
    files={"bin/tbls-hello": SUB})
add("ext-sub-dot", ["hello"], {"PATH": ".:/usr/bin:/bin"}, files={"tbls-hello": SUB})
add("ext-sub-dot-execerrdot0", ["hello"], {"PATH": ".:/usr/bin:/bin", "GODEBUG": "execerrdot=0"},
    files={"tbls-hello": SUB}, dev="behaviour")
add("complete-reldir-execerrdot0", ["__complete", "hel"], {"PATH": "bin:/usr/bin:/bin", "GODEBUG": "execerrdot=0"},
    files={"bin/tbls-hello": SUB})
add("ext-driver-godebug", ["out", "-t", "json", "foo://bar"], {"PATH": "{w}/bin:/usr/bin:/bin", "GODEBUG": "http2debug=2"},
    files={"bin/tbls-driver-foo": DRV})
add("ext-driver-reldir-execerrdot0", ["out", "-t", "json", "foo://bar"], {"PATH": "bin:/usr/bin:/bin", "GODEBUG": "execerrdot=0"},
    files={"bin/tbls-driver-foo": DRV})


def run(binary, case, d):
    work = os.path.join(d, "w")
    shutil.copytree(FILES, work, symlinks=True)
    for k, v in case.get("files", {}).items():
        p = os.path.join(work, k)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(v)
        if k.startswith("bin/") or k.startswith("tbls-"):
            os.chmod(p, 0o755)
    home = os.path.join(d, "home")
    os.makedirs(home, exist_ok=True)
    fb = os.path.join(d, "fallback.log")
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "RUST_ANYTHING_FALLBACK_LOG": fb}
    env.update({k: v.replace("{w}", work) for k, v in case["env"].items()})
    r = subprocess.run([binary] + case["args"], cwd=work, env=env, capture_output=True, timeout=180)
    declined = os.path.exists(fb) and os.path.getsize(fb) > 0
    return (r.stdout.replace(work.encode(), b"{w}"), r.stderr.replace(work.encode(), b"{w}"), r.returncode), declined


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ""
    n = {"SAME": 0, "DEVIATION": 0, "DECLINED": 0, "DIFF": 0}
    for c in C:
        if flt not in c["name"]:
            continue
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            g, _ = run(GO, c, d1)
            r, declined = run(RS, c, d2)
        if declined:
            tag = "DECLINED" if "fips140" in c["name"] else "DIFF"
        elif g == r:
            tag = "SAME"
        elif c["dev"] == "behaviour" or (c["dev"] == "stderr" and g[0] == r[0] and g[2] == r[2]):
            tag = "DEVIATION"
        else:
            tag = "DIFF"
        n[tag] += 1
        print(f"[{tag}] {c['name']}")
        if tag != "SAME":
            print(f"    go:   exit {g[2]} stderr {g[1][:200]!r}")
            print(f"    rust: exit {r[2]} stderr {r[1][:200]!r}" + (" (declined)" if declined else ""))
    print(f"\nTOTAL {sum(n.values())}: same {n['SAME']}, approved deviation {n['DEVIATION']}, "
          f"declined {n['DECLINED']}, DIFF {n['DIFF']}")
    return 1 if n["DIFF"] else 0


if __name__ == "__main__":
    sys.exit(main())
