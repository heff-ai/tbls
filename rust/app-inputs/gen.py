#!/usr/bin/env python3
"""Generate the app-record inputs for tbls: doc/out/lint/diff against every
database in compose.yml (DSNs from the Makefile, configs from testdata/).
Run: python3 rust/app-inputs/gen.py > rust/app-inputs/cases.jsonl"""
import json

PG95 = "pg://postgres:pgpass@localhost:55432/testdb?sslmode=disable"
PG = "pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable"
PG18 = "pg://postgres:pgpass@localhost:55418/testdb?sslmode=disable"
MY56 = "my://root:mypass@localhost:33306/testdb"
MY = "my://root:mypass@localhost:33308/testdb"
MYREL = "my://root:mypass@localhost:33308/relations"
MYRELS = "my://root:mypass@localhost:33308/relations_singular"
MARIA = "maria://root:mypass@localhost:33309/testdb"
MS = "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb"
AZ = "ms://SA:MSSQLServer-Passw0rd@localhost:11433/azuresqldb?TrustServerCertificate=true"
MONGO = "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin"
DYNAMO = "dynamodb://ap-northeast-1"
CH = "clickhouse://default@localhost:9000/testdb"
SQ = "sq://testdata/testdb.sqlite3"

AWS = {"AWS_ENDPOINT_URL": "http://localhost:18000", "AWS_ACCESS_KEY_ID": "dummy",
       "AWS_SECRET_ACCESS_KEY": "dummy", "AWS_DEFAULT_REGION": "ap-northeast-1"}

# name, dsn, config (or None), sample dir (or None), env
TARGETS = [
    ("postgres95", PG95, "testdata/test_tbls_postgres.yml", "sample/postgres95", {}),
    ("postgres", PG, "testdata/test_tbls_postgres.yml", "sample/postgres", {}),
    ("postgres18", PG18, None, None, {}),
    ("mysql56", MY56, "testdata/test_tbls.yml", "sample/mysql56", {}),
    ("mysql", MY, "testdata/test_tbls.yml", "sample/mysql", {}),
    ("detect_relations", MYREL, "testdata/test_tbls_detect_relations.yml", "sample/detect_relations", {}),
    ("detect_relations_singular", MYRELS, "testdata/test_tbls_detect_relations_singular.yml", "sample/detect_relations_singular", {}),
    ("mariadb", MARIA, "testdata/test_tbls.yml", "sample/mariadb", {}),
    ("mssql", MS, "testdata/test_tbls_mssql.yml", "sample/mssql", {}),
    ("azuresql", AZ, "testdata/test_tbls_azuresql.yml", "sample/azuresql", {}),
    ("mongo", MONGO, None, "sample/mongo", {}),
    ("dynamodb", DYNAMO, "testdata/test_tbls_dynamodb.yml", "sample/dynamodb", AWS),
    ("clickhouse", CH, None, "sample/clickhouse", {}),
    ("sqlite", SQ, "testdata/test_tbls.yml", "sample/sqlite", {}),
]

# Config variants from the Makefile's doc/testdoc targets (mysql 8 testdb).
VARIANTS = [
    ("exclude", MY, "testdata/exclude_test_tbls.yml", "sample/exclude", []),
    ("dict", MY, "testdata/dict_test_tbls.yml", "sample/dict", []),
    ("font", MY, "testdata/font_test_tbls.yml", None, []),
    ("number", MY, "testdata/number_test_tbls.yml", "sample/number", []),
    ("hide", MY, "testdata/hide_test_tbls.yml", "sample/hide", []),
    ("hide_not_related_column", MY, "testdata/test_tbls_hide_not_related_column.yml", "sample/hide_not_related_column", []),
    ("viewpoints", MY, "testdata/test_tbls_viewpoints.yml", "sample/viewpoints", []),
    ("adjust", PG, "testdata/test_tbls_postgres.yml", "sample/adjust", ["-j"]),
    ("png", MY, "testdata/test_tbls.yml", None, ["-t", "png"]),
    ("mermaid", MY, "testdata/test_tbls.yml", None, ["-t", "mermaid"]),
]

OUT_FORMATS = ["json", "yaml", "md", "dot", "plantuml", "mermaid", "config"]

cases = []


def add(name, args, env=None, files=None, remove=None):
    c = {"name": name, "args": args}
    if env:
        c["env"] = env
    if files:
        c["files"] = files
    if remove:
        c["remove"] = remove
    cases.append(c)


def cfg(c):
    return ["-c", c] if c else []


for name, dsn, conf, sample, env in TARGETS:
    add(f"doc-{name}", ["doc", dsn, *cfg(conf), "-f", f"out/{name}"], env)
    for fmt in OUT_FORMATS:
        add(f"out-{name}-{fmt}", ["out", dsn, *cfg(conf), "-t", fmt], env)
    add(f"lint-{name}", ["lint", dsn, *cfg(conf)], env)
    if sample:
        add(f"diff-{name}", ["diff", dsn, *cfg(conf), sample], env)

for name, dsn, conf, sample, extra in VARIANTS:
    add(f"doc-{name}", ["doc", dsn, *cfg(conf), *extra, "-f", f"out/{name}"])
    add(f"lint-{name}", ["lint", dsn, *cfg(conf)])
    if sample:
        add(f"diff-{name}", ["diff", dsn, *cfg(conf), *extra, sample])

# out: file outputs and binary formats, filters, viewpoints, sort.
add("out-mysql-xlsx-file", ["out", MY, "-c", "testdata/test_tbls.yml", "-t", "xlsx", "-o", "out/mysql.xlsx"])
add("out-mysql-svg-file", ["out", MY, "-c", "testdata/test_tbls.yml", "-t", "svg", "-o", "out/schema.svg"])
add("out-sqlite-png-file", ["out", SQ, "-c", "testdata/test_tbls.yml", "-t", "png", "-o", "out/schema.png"])
add("out-sqlite-json-file", ["out", SQ, "-c", "testdata/test_tbls.yml", "-t", "json", "-o", "out/schema.json"])
add("out-postgres-md-table", ["out", PG, "-c", "testdata/test_tbls_postgres.yml", "-t", "md", "--table", "administrator.blogs"])
add("out-sqlite-dot-table-distance", ["out", SQ, "-c", "testdata/test_tbls.yml", "-t", "dot", "--table", "posts", "--distance", "1"])
add("out-mysql-json-include-exclude", ["out", MY, "-c", "testdata/test_tbls.yml", "-t", "json", "--include", "user*", "--exclude", "user_options"])
add("out-mysql-sort-json", ["out", MY, "-c", "testdata/test_tbls.yml", "-t", "json", "--sort"])
add("out-viewpoints-md-0", ["out", MY, "-c", "testdata/test_tbls_viewpoints.yml", "-t", "md", "--viewpoint", "0"])
add("out-viewpoints-mermaid-1", ["out", MY, "-c", "testdata/test_tbls_viewpoints.yml", "-t", "mermaid", "--viewpoint", "1"])
add("out-mysql-label", ["out", MY, "-c", "testdata/test_tbls.yml", "-t", "json", "--label", "green"])
add("out-sqlite-unknown-format", ["out", SQ, "-t", "nosuchformat"])

# diff: DSN vs DSN, JSON datasource, sort, env-driven DSN and doc path.
add("diff-postgres18-vs-postgres", ["diff", PG18, PG])
add("diff-json-sqlite", ["diff", "json://testdata/testdb.json", "sample/sqlite"])
add("diff-mysql-sort", ["diff", MY, "-c", "testdata/test_tbls.yml", "--sort", "sample/mysql"])
add("doc-env-mysql56", ["doc", "-c", "testdata/test_tbls.yml", "-f"], {"TBLS_DSN": MY56, "TBLS_DOC_PATH": "out/env_mysql56"})
add("diff-env-mysql56", ["diff", "-c", "testdata/test_tbls.yml"], {"TBLS_DSN": MY56, "TBLS_DOC_PATH": "sample/mysql56"})
add("doc-sqlite-without-er", ["doc", SQ, "-c", "testdata/test_tbls.yml", "--without-er", "-f", "out/noer"])
add("doc-sqlite-base-url", ["doc", SQ, "-c", "testdata/test_tbls.yml", "-b", "https://example.com/docs", "-f", "out/baseurl"])
add("doc-sqlite-table-filter", ["doc", SQ, "-c", "testdata/test_tbls.yml", "--table", "posts", "-f", "out/posts_only"])

# error paths
add("doc-exists-no-force", ["doc", SQ, "-c", "testdata/test_tbls.yml", "sample/sqlite"])
add("doc-no-dsn", ["doc", "-f", "out/nodsn"])
add("out-bad-scheme", ["out", "nosuchdb://x/y"])
add("out-unreachable-pg", ["out", "pg://postgres:pgpass@localhost:1/testdb?sslmode=disable"])
add("lint-missing-config", ["lint", SQ, "-c", "testdata/no_such_config.yml"])
add("diff-missing-docpath", ["diff", SQ, "-c", "testdata/test_tbls.yml", "sample/no_such_dir"])
add("out-mysql-bad-password", ["out", "my://root:wrong@localhost:33308/testdb"])

# remaining commands and flags (obligations: command/flag families)
add("version", ["version"])
for sh in ["bash", "zsh", "fish", "powershell"]:
    add(f"completion-{sh}", ["completion", sh])
add("completion-bash-out-file", ["completion", "bash", "-o", "completion.bash"])
add("ls-sqlite", ["ls", "--dsn", SQ, "-c", "testdata/test_tbls.yml"])
add("ls-sqlite-long", ["ls", "--dsn", SQ, "-c", "testdata/test_tbls.yml", "-l"])
add("ls-postgres-long", ["ls", "--dsn", PG, "-c", "testdata/test_tbls_postgres.yml", "--long"])
add("ls-mysql-table-distance", ["ls", "--dsn", MY, "-c", "testdata/test_tbls.yml", "--table", "posts", "--distance", "1"])
add("ls-mysql-include-exclude-label", ["ls", "--dsn", MY, "-c", "testdata/test_tbls.yml", "--include", "user*", "--exclude", "user_options", "--label", "green"])
for name, dsn, conf in [("sqlite", SQ, "testdata/test_tbls.yml"), ("postgres", PG, "testdata/test_tbls_postgres.yml"), ("mysql", MY, "testdata/test_tbls.yml")]:
    add(f"coverage-{name}", ["coverage", dsn, "-c", conf])
    add(f"coverage-{name}-json", ["coverage", "--dsn", dsn, "-c", conf, "--format", "json"])
add("doc-sqlite-rm-dist", ["doc", SQ, "-c", "testdata/test_tbls.yml", "--rm-dist", "--er-format", "mermaid", "--force", "out/rmdist"])
add("doc-sqlite-dsn-flag", ["doc", "--dsn", SQ, "-c", "testdata/test_tbls.yml", "--adjust-table", "--base-url", "https://example.com", "-f", "out/dsnflag"])
add("out-sqlite-format-long", ["out", "--dsn", SQ, "--config", "testdata/test_tbls.yml", "--format", "md", "--out", "README.out.md"])
add("diff-sqlite-er-format", ["diff", SQ, "-c", "testdata/test_tbls.yml", "--er-format", "svg", "sample/sqlite"])
for cmd in ["doc", "out", "lint", "diff", "ls", "coverage"]:
    add(f"{cmd}-when-false", [cmd, SQ, "--when", "false"])
add("lint-when-env-true", ["lint", "--dsn", SQ, "-c", "testdata/test_tbls.yml", "--when", "$TBLS_TEST_WHEN == 'yes'"], {"TBLS_TEST_WHEN": "yes"})
add("lint-when-env-false", ["lint", "--dsn", SQ, "-c", "testdata/test_tbls.yml", "--when", "$TBLS_TEST_WHEN == 'yes'"], {"TBLS_TEST_WHEN": "no"})
add("out-when-bad-expr", ["out", SQ, "--when", "(("])
add("root-when-false", ["--when", "false", "doc"])
add("root-no-args", [])
add("root-unknown-command", ["nosuchcommand"])

# --- Wave 12 (D14, D15): obligation inputs, `--flag=value` routing, wave 6 inputs ---
# The reviewed group-B inputs (and the D15 xlsx cases) of the obligation review.
import os as _os
_here = _os.path.dirname(_os.path.abspath(__file__))
with open(_os.path.join(_here, "..", "research", "obligations-proposed-inputs.jsonl")) as _f:
    for _line in _f:
        if _line.strip():
            cases.append(json.loads(_line))

# Semantic traps of earlier recordings that the 300-trap sample no longer draws once the inputs
# above joined the pool (re-recording 2026-12-13): kept as inputs so no recorded behavior is
# lost (each checked against the netgo build before it was kept).
with open(_os.path.join(_here, "kept-traps.jsonl")) as _f:
    for _line in _f:
        if _line.strip():
            cases.append(json.loads(_line))

# `--flag=value` and `-f=value` spellings (pflag; rust/research/fallback-audit.md item 1).
add("route-eq-out-format", ["out", SQ, "--format=mermaid"])
add("route-eq-out-dsn-short-t", ["out", "--dsn=" + SQ, "-t=plantuml"])
add("route-eq-out-table-distance", ["out", SQ, "-t", "json", "--table=posts", "--distance=1"])
add("route-eq-out-include-exclude", ["out", SQ, "-t", "dot", "--include=user*,posts", "--exclude=user_options"])
add("route-eq-out-label", ["out", SQ, "-c=testdata/test_tbls.yml", "--label=green", "-t", "json"])
add("route-eq-out-config-out", ["out", SQ, "--config=testdata/test_tbls.yml", "-t", "md", "--out=README.eq.md"])
add("route-eq-out-short-o", ["out", SQ, "-t", "yaml", "-o=schema.eq.yml"])
add("route-eq-out-sort-when", ["out", SQ, "--sort=true", "--when=true", "-t", "json"])
add("route-eq-out-when-false", ["out", SQ, "--when=false"])
add("route-eq-out-viewpoint", ["out", SQ, "-c", "testdata/test_tbls.yml", "--viewpoint=0", "-t", "md"])
add("route-eq-doc-flags", ["doc", "--dsn=" + SQ, "-c", "testdata/test_tbls.yml", "--force=true", "--er-format=mermaid", "--adjust-table=true", "--base-url=https://example.com/b", "case/doc"])
add("route-eq-doc-short-bools", ["doc", SQ, "-c=testdata/test_tbls.yml", "-f=true", "-j=true", "--without-er=true", "--rm-dist=false", "case/doc2"])
add("route-eq-doc-table", ["doc", SQ, "-c", "testdata/test_tbls.yml", "--table=posts", "--er-format=mermaid", "case/doc3"])
add("route-eq-ls-long", ["ls", "--dsn=" + SQ, "-c=testdata/test_tbls.yml", "--long=true", "--table=users", "--distance=1"])
add("route-eq-ls-include-label", ["ls", "--dsn=" + SQ, "-c", "testdata/test_tbls.yml", "--include=post*", "--exclude=post_comments", "--label=green"])
add("route-eq-coverage-format", ["coverage", "--dsn=" + SQ, "-c=testdata/test_tbls.yml", "--format=json"])
add("route-eq-coverage-short-t", ["coverage", SQ, "-t=json", "--when=true"])
add("route-eq-lint-dsn-config", ["lint", "--dsn=" + SQ, "--config=testdata/test_tbls.yml"])
add("route-eq-diff-flags", ["diff", SQ, "-c=testdata/test_tbls.yml", "--er-format=svg", "--sort=false", "sample/sqlite"])
add("route-eq-diff-adjust", ["diff", SQ, "--config=testdata/test_tbls.yml", "--adjust-table=true", "sample/sqlite"])
add("route-eq-completion-out", ["completion", "zsh", "--out=completion.eq.zsh"])
add("route-eq-completion-short-o", ["completion", "fish", "-o=completion.eq.fish"])
add("route-eq-root-when", ["--when=false", "doc"])
add("route-eq-bool-bad-value", ["doc", SQ, "--force=maybe", "case/doc4"])
add("route-eq-int-bad-value", ["out", SQ, "--distance=x"])
add("route-eq-empty-value", ["out", "--dsn=", "-t", "json"])

# Wave 6 inputs: config ${VAR} expansion, ls -l widths with Unicode names, missing external driver.
add("w6-config-env-expand", ["out", "-c", "case/tbls.yml", "-t", "md"],
    {"TBLS_TEST_DSN": SQ, "TBLS_TEST_NAME": "expanded"},
    {"case/tbls.yml": "dsn: ${TBLS_TEST_DSN}\nname: ${TBLS_TEST_NAME}\ndocPath: ${TBLS_TEST_UNSET:-case/doc}\ncomments:\n  - table: users\n    tableComment: \"$TBLS_TEST_NAME users\"\n"})
add("w6-config-env-expand-doc", ["doc", "-c", "case/tbls.yml", "--without-er"],
    {"TBLS_TEST_DSN": SQ, "TBLS_TEST_DOC": "case/expanded-doc"},
    {"case/tbls.yml": "dsn: ${TBLS_TEST_DSN}\ndocPath: ${TBLS_TEST_DOC}\n"})
_uni = json.dumps({"name": "unicode", "tables": [
    {"name": "ユーザー", "type": "TABLE", "comment": "利用者テーブル ±§", "columns": [{"name": "id", "type": "int", "nullable": False}]},
    {"name": "café_☕", "type": "VIEW", "comment": "emoji 🍣 and ½ ambiguous ‐ widths", "columns": [{"name": "x", "type": "text", "nullable": True}]},
    {"name": "plain", "type": "TABLE", "comment": "ascii", "columns": [{"name": "y", "type": "text", "nullable": True}]}]})
add("w6-ls-long-unicode", ["ls", "--dsn", "json://case/schema.json", "-l"], {"RUNEWIDTH_EASTASIAN": "0"}, {"case/schema.json": _uni})
add("w6-ls-long-unicode-eastasian", ["ls", "--dsn=json://case/schema.json", "-l"], {"RUNEWIDTH_EASTASIAN": "1"}, {"case/schema.json": _uni})
add("w6-ext-driver-missing", ["out", "nosuchext://x", "-t", "json"], {"PATH": "testdata/bin:/usr/bin:/bin"})

# Obligations of the registry's group C that an offline recording can reach (D13/D14).
add("obl-analyze-dburl-open-error", ["out", "snowflake://u:p@acct/db/sch?authenticator=bogus", "-t", "json"])
add("obl-analyze-dburl-open-error-snowflake-timeout", ["out", "snowflake://u:p@acct/db/sch?loginTimeout=abc", "-t", "json"])
add("obl-azuresql-login-error", ["out", "azuresql://SA:wrong@localhost:11433?database=azuresqldb&TrustServerCertificate=true", "-t", "json"])
add("obl-azuresql-dial-error", ["out", "azuresql://SA:x@127.0.0.1:1?database=azuresqldb", "-t", "json"])
add("obl-spanner-emulator-analyze-error", ["out", "spanner://p1/i1/db1", "-t", "json"], {"SPANNER_EMULATOR_HOST": "127.0.0.1:1"})
add("obl-github-no-credentials", ["out", "github://k1LoW/tbls/testdata/test_schema.json", "-t", "json"],
    {"GITHUB_API_URL": "http://127.0.0.1:1/", "GITHUB_TOKEN": "", "GH_TOKEN": "", "GITHUB_ENTERPRISE_TOKEN": "", "GH_ENTERPRISE_TOKEN": "", "HOME": "case/home", "XDG_CONFIG_HOME": "case/home", "GH_CONFIG_DIR": "case/home", "PATH": "/nonexistent"})
add("obl-github-api-refused", ["out", "github://k1LoW/tbls/testdata/test_schema.json", "-t", "json"],
    {"GITHUB_API_URL": "http://127.0.0.1:1/", "GITHUB_TOKEN": "dummy"})

for c in cases:
    print(json.dumps(c))
