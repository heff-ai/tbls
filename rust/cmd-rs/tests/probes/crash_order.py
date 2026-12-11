#!/usr/bin/env python3
"""Go panics (D7, ADR-024), random map order (D8, ADR-026) and DEBUG=1 (D5, ADR-025):
Go ./tbls vs the Rust front door, through the command line.

Usage: crash_order.py <scratch dir> [case-name-substring]

- crash cases: stdout, the FIRST stderr line and the exit code must be identical (the rest of
  Go's stderr is its goroutine dump / runtime stack, dropped on purpose by ADR-024); the Rust
  stderr must be that first line only (plus `fatal error: stack overflow` for a stack
  overflow, which is Go's third line).
- order cases: Go runs RUNS times; the Rust answer (stdout, stderr, exit code) must be one of
  the answers Go gave (the port picks one fixed order, ADR-026).
- debug cases: with DEBUG=1 the Rust stdout and exit code must equal Go's stdout without
  DEBUG (Go appends `k1LoW/errors` stack frames, ADR-025), the Rust stderr must hold the
  diagnostic header, and no secret from the command line or environment may appear in it.
- crashdoc cases (`doc` with a template Go's template.Must rejects): exit code 2 and the first
  stderr line equal Go's; the Rust stdout is a prefix of Go's and the port leaves no file Go
  does not (Go's partly written files are not reproduced, ADR-024).
- plain cases: byte-identical (stdout, stderr, exit code).

A Rust run that fell back to Go (RUST_ANYTHING_FALLBACK_LOG) counts as declined.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys

ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls"
RUST = os.environ.get("RUST_TBLS", f"{ROOT}/rust/app/target/debug/tbls")
RUNS = 30


def make_db(path, tables, fks=()):
    """A scratch SQLite database (never under testdata/)."""
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    for t in tables:
        con.execute(f"CREATE TABLE {t} (id INTEGER PRIMARY KEY, name TEXT, ref INTEGER)")
    for child, parent in fks:
        con.execute(f"DROP TABLE {child}")
        con.execute(
            f"CREATE TABLE {child} (id INTEGER PRIMARY KEY, name TEXT, ref INTEGER"
            f" REFERENCES {parent}(id))"
        )
    con.commit()
    con.close()


CASES = []


def case(name, kind, args, files=None, env=None):
    CASES.append({"name": name, "kind": kind, "args": args, "files": files or {}, "env": env or {}})


# --- D7: Go panics ---------------------------------------------------------------------------
case("bq-no-dataset", "crash", ["out", "bq://proj"])
case("bq-no-dataset-trailing", "crash", ["out", "bigquery://proj?creds=x"])
case("spanner-no-path", "crash", ["out", "spanner://proj"])
case("spanner-instance-only", "crash", ["out", "spanner://proj/inst"])
case("yaml-labels-str-tag", "crash", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "dsn: sq://./t.db\nlabels: !!str x\n"})
case("yaml-alias-recursion-dsn", "crash", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "dsn: &a\n  url: *a\n"})
case("yaml-alias-recursion-format", "crash", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "format: &a\n  adjust: *a\ndsn: sq://./t.db\n"})
case("yaml-alias-recursion-dict", "crash", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "dsn: sq://./t.db\ndict: &a\n  x: *a\n"})
case("interpolate-overflow", "crash", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "dsn: sq://./t.db\nname: ${HOME:1:9223372036854775807}\n"})
case("interpolate-overflow-2", "crash", ["ls", "-c", "c.yml"],
     {"c.yml": "dsn: sq://./t.db\ndesc: x${HOME:3:9223372036854775806}y\n"})
case("template-parse-error-dot", "crash", ["out", "-c", "c.yml", "-t", "dot"],
     {"c.yml": "dsn: sq://./t.db\ntemplates:\n  dot:\n    schema: t.tmpl\n",
      "t.tmpl": "{{ .Schema.Name "})
case("template-parse-error-md-out", "crash", ["out", "-c", "c.yml", "-t", "md"],
     {"c.yml": "dsn: sq://./t.db\ntemplates:\n  md:\n    index: t.tmpl\n",
      "t.tmpl": "{{ end }}"})
case("template-parse-error-plantuml", "crash", ["out", "-c", "c.yml", "-t", "plantuml"],
     {"c.yml": "dsn: sq://./t.db\ntemplates:\n  puml:\n    schema: t.tmpl\n",
      "t.tmpl": "{{ if }}"})
case("template-parse-error-mermaid-o", "crash", ["out", "-c", "c.yml", "-t", "mermaid", "-o", "o.txt"],
     {"c.yml": "dsn: sq://./t.db\ntemplates:\n  mermaid:\n    schema: t.tmpl\n",
      "t.tmpl": "{{ .Nope"})
# doc with a template Go's template.Must rejects (ADR-024, deliberate deviation in the files):
# Go writes the files before the panic (README.md, the ER images) plus an empty one for the page
# it was rendering; the port checks the templates before it writes, so it leaves no
# half-written document. Exit code 2 and the first stderr line are Go's; the Rust stdout (the
# paths it wrote) is a prefix of Go's and every file it leaves is one Go leaves too.
case("template-parse-error-doc", "crashdoc", ["doc", "-c", "c.yml", "--force", "--without-er"],
     {"c.yml": "dsn: sq://./t.db\ndocPath: out\ntemplates:\n  md:\n    table: t.tmpl\n",
      "t.tmpl": "{{ range }}"})
case("template-parse-error-doc-index", "crashdoc", ["doc", "-c", "c.yml", "--force", "--without-er"],
     {"c.yml": "dsn: sq://./t.db\ndocPath: out\ntemplates:\n  md:\n    index: t.tmpl\n",
      "t.tmpl": "{{ end }}"})
case("template-parse-error-doc-index-er", "crashdoc", ["doc", "-c", "c.yml", "--force"],
     {"c.yml": "dsn: sq://./t.db\ndocPath: out\ner:\n  format: svg\ntemplates:\n  md:\n    index: t.tmpl\n",
      "t.tmpl": "{{ end }}"})
case("template-parse-error-doc-dot", "crashdoc", ["doc", "-c", "c.yml", "--force"],
     {"c.yml": "dsn: sq://./t.db\ndocPath: out\ntemplates:\n  dot:\n    schema: t.tmpl\n",
      "t.tmpl": "{{ end }}"})
case("template-parse-error-doc-rm-dist", "crashdoc", ["doc", "-c", "c.yml", "--rm-dist"],
     {"c.yml": "dsn: sq://./t.db\ndocPath: out\ntemplates:\n  md:\n    table: t.tmpl\n",
      "t.tmpl": "{{ range }}", "out/old.md": "old\n"})
case("yaml-alias-recursion-dsn-2", "crash", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "dsn: &a\n  url: *a\nformat: {}\n"})

# --- D8: random map order ---------------------------------------------------------------------
case("lint-unrelated-3", "order", ["lint", "-c", "c.yml"],
     {"c.yml": "dsn: sq://./u.db\nlint:\n  unrelatedTable:\n    enabled: true\n"})
case("lint-unrelated-5-allornothing", "order", ["lint", "-c", "c.yml"],
     {"c.yml": "dsn: sq://./v.db\nlint:\n  unrelatedTable:\n    enabled: true\n    allOrNothing: true\n"})
case("comments-missing-keys", "order", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "dsn: sq://./t.db\ncomments:\n  - table: users\n    columnComments:\n"
               "      zz_missing: a\n      aa_missing: b\n      mm_missing: c\n      username: d\n"})
case("index-comments-missing-keys", "order", ["out", "-c", "c.yml", "-t", "json"],
     {"c.yml": "dsn: sq://./t.db\ncomments:\n  - table: users\n    indexComments:\n"
               "      idx_b: a\n      idx_a: b\n"})
case("azuresql-colliding-keys", "order", ["out", "azuresql://h/db?Database=x&DATABASE=y"])
case("azuresql-colliding-keys-3", "order",
     ["out", "azuresql://h/db?ENCRYPT=1&Database=x&Encrypt=2&DATABASE=y"])
case("mssql-tls-colliding-keys", "order", ["out", "-c", "c.yml"],
     {"c.yml": "dsn:\n  url: sqlserver://u:p@127.0.0.1:1/db?ENCRYPT=true&Encrypt=true&Database=x&DATABASE=y\n"
               "  tls:\n    ca: ca.pem\n", "ca.pem": ""})
case("mssql-dsn-duplicate-keys", "order",
     ["out", "sqlserver://u:p@127.0.0.1:1/db?App=x&app=y&Workstation=a&WORKSTATION=b"])

import hashlib  # noqa: E402

case("sso-token-bad-fields", "order", ["out", "dynamodb://us-east-1"],
     {".aws/config": "[profile p]\nsso_session = s\nsso_account_id = 123\nsso_role_name = r\n"
                     "region = us-east-1\n[sso-session s]\nsso_start_url = https://x.awsapps.com/start\n"
                     "sso_region = us-east-1\n",
      ".aws/sso/cache/%s.json" % hashlib.sha1(b"s").hexdigest():
          '{"clientId": 5, "accessToken": 1, "expiresAt": 2, "refreshToken": 3}'},
     env={"AWS_PROFILE": "p"})
case("mysql-strict", "crash", ["out", "mysql://u:p@127.0.0.1:1/db?timeout=1s&strict=true"])
case("aws-config-lone-quote", "crash", ["out", "dynamodb://us-east-1"],
     {".aws/config": "[profile p]\nregion = '\n"}, env={"AWS_PROFILE": "p"})

# --- D5: DEBUG=1 -------------------------------------------------------------------------------
SECRET = "s3cr3t-Pa55"
case("debug-conn-refused", "debug",
     ["out", f"postgres://alice:{SECRET}@127.0.0.1:1/x?sslmode=disable"], env={"DEBUG": "1"})
case("debug-config-error", "debug", ["out", "-c", "c.yml"],
     {"c.yml": "dsn: [1, 2\n"}, env={"DEBUG": "true"})
case("debug-missing-file", "debug", ["out", "sq://./nope/missing.db"], env={"DEBUG": "T"})
case("debug-env-secret", "debug",
     ["out", f"mysql://bob:{SECRET}@127.0.0.1:1/x"], env={"DEBUG": "1", "MYSQL_PWD": "envsecret99"})
case("debug-false", "plain", ["out", "sq://./nope/missing.db"], env={"DEBUG": "0"})
case("debug-bogus", "plain", ["out", "sq://./nope/missing.db"], env={"DEBUG": "yes"})
case("debug-cobra-error", "debug", ["out", "--nope"], env={"DEBUG": "1"})
case("debug-ok", "plain", ["out", "sq://./t.db", "-t", "json"], env={"DEBUG": "1"})


def run(binary, c, work, env_extra):
    env = {"PATH": "/usr/bin:/bin", "HOME": work, "LANG": "C"}
    env.update(env_extra)
    if binary == RUST:
        env["RUST_ANYTHING_FALLBACK_LOG"] = os.path.join(work, "fallback.log")
    p = subprocess.run([binary] + c["args"], cwd=work, env=env, capture_output=True, timeout=120)
    fell_back = os.path.exists(os.path.join(work, "fallback.log")) and os.path.getsize(
        os.path.join(work, "fallback.log")) > 0
    if fell_back:
        os.remove(os.path.join(work, "fallback.log"))
    return p.stdout, p.stderr, p.returncode, fell_back


def files_of(work):
    out = set()
    for root, _, fs in os.walk(work):
        for f in fs:
            rel = os.path.relpath(os.path.join(root, f), work)
            if rel != "fallback.log":
                out.add(rel)
    return out


def setup(base, c):
    work = os.path.join(base, c["name"])
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    shutil.copy(f"{ROOT}/rust/app-cases/files/testdata/testdb.sqlite3", os.path.join(work, "t.db"))
    make_db(os.path.join(work, "u.db"), ["zeta", "alpha", "mid", "linked", "parent"],
            [("linked", "parent")])
    make_db(os.path.join(work, "v.db"), ["e1", "d2", "c3", "b4", "a5", "kid", "mom"],
            [("kid", "mom")])
    for name, text in c["files"].items():
        os.makedirs(os.path.dirname(os.path.join(work, name)), exist_ok=True)
        with open(os.path.join(work, name), "w") as f:
            f.write(text)
    return work


def main():
    base = sys.argv[1]
    only = sys.argv[2] if len(sys.argv) > 2 else ""
    os.makedirs(base, exist_ok=True)
    tally = {"cases": 0, "identical": 0, "approved-deviation": 0, "declined": 0, "mismatched": 0}
    rows = []
    unexpected = 0
    for c in CASES:
        if only and only not in c["name"]:
            continue
        tally["cases"] += 1
        work = setup(base, c)
        r_out, r_err, r_code, fb = run(RUST, c, work, c["env"])
        verdict, note = "mismatched", ""
        if fb:
            verdict, note = "declined", "fell back to Go" + (" (expected)" if c["kind"] == "decline" else "")
            unexpected += c["kind"] != "decline"
        elif c["kind"] == "decline":
            verdict, note = "mismatched", "expected a decline"
        elif c["kind"] == "crash":
            g_out, g_err, g_code, _ = run(GO, c, work, c["env"])
            g_first = g_err.split(b"\n")[0]
            r_lines = r_err.split(b"\n")
            ok = (r_out == g_out and r_code == g_code == 2 and r_lines[0] == g_first
                  and g_first.startswith((b"panic: ", b"runtime: goroutine stack exceeds")))
            extra = [l for l in r_lines[1:] if l]
            if g_first.startswith(b"runtime:"):
                ok = ok and extra == [b"fatal error: stack overflow"] and b"\nfatal error: stack overflow\n" in g_err
            else:
                ok = ok and extra == []
            verdict = "approved-deviation" if ok else "mismatched"
            note = g_first.decode("utf-8", "replace")
        elif c["kind"] == "crashdoc":
            # Go and the port each start from a fresh copy of the case's files.
            work_go = setup(base, dict(c, name=c["name"] + "-go"))
            before = files_of(work_go)
            g_out, g_err, g_code, _ = run(GO, c, work_go, c["env"])
            g_first = g_err.split(b"\n")[0]
            r_files, g_files = files_of(work), files_of(work_go)
            ok = (r_code == g_code == 2 and r_err == g_first + b"\n"
                  and g_first.startswith(b"panic: ") and g_out.startswith(r_out)
                  and (r_out == b"" or r_out.endswith(b"\n"))
                  and set(r_files) <= set(g_files) | set(before))
            verdict = "approved-deviation" if ok else "mismatched"
            note = g_first.decode("utf-8", "replace") + f" (Go leaves {len(set(g_files) - set(before))} new files, the port {len(set(r_files) - set(before))})"
        elif c["kind"] == "order":
            seen = set()
            for _ in range(RUNS):
                g = run(GO, c, work, c["env"])[:3]
                seen.add(g)
            r = (r_out, r_err, r_code)
            ok = r in seen
            verdict = "approved-deviation" if ok and len(seen) > 1 else ("identical" if ok else "mismatched")
            note = f"Go gave {len(seen)} distinct answers in {RUNS} runs"
        elif c["kind"] == "debug":
            plain_env = {k: v for k, v in c["env"].items() if k != "DEBUG"}
            g_out, g_err, g_code, _ = run(GO, c, work, plain_env)
            secrets = [SECRET, "envsecret99"]
            leaks = [s for s in secrets if s.encode() in r_err]
            ok = (r_out == g_out and r_code == g_code and g_code != 0
                  and r_err.startswith(g_err) and b"DEBUG: Rust diagnostic" in r_err
                  and b"backtrace" in r_err and not leaks)
            verdict = "approved-deviation" if ok else "mismatched"
            note = "leaked " + ",".join(leaks) if leaks else ""
        else:
            g = run(GO, c, work, c["env"])[:3]
            verdict = "identical" if (r_out, r_err, r_code) == g else "mismatched"
        tally[verdict] += 1
        rows.append((c["name"], c["kind"], verdict, note))
        if verdict == "mismatched":
            print(f"MISMATCH {c['name']}: rust code {r_code} stdout {r_out[:200]!r} stderr {r_err[:300]!r}")
    for r in rows:
        print("%-40s %-6s %-19s %s" % r)
    print(json.dumps(tally))
    return 0 if tally["mismatched"] == 0 and unexpected == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
