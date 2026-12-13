import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import case, summary
SQ = "sq://@D/testdb.sqlite3"
def mkbin(d, name, body):
    os.makedirs(d + "/bin", exist_ok=True)
    p = f"{d}/bin/{name}"; open(p, "w").write(body); os.chmod(p, 0o755)
CAT = "#!/bin/sh\nls -l \"$TBLS_SCHEMA\" | cut -c1-10\nsha256sum < \"$TBLS_SCHEMA\"\nenv | grep ^TBLS_ | grep -v -e TBLS_SCHEMA -e TBLS_RUST_NO_FALLBACK | sort\n"
E = {"PATH": "@D/bin:/usr/bin:/bin"}
for nm, files in [("plain", {".tbls.yml": f"dsn: {SQ}\n"}),
                  ("cfg-mod", {".tbls.yml": f"dsn: {SQ}\ncomments:\n  - table: posts\n    tableComment: hi\nexclude: [logs]\nrelations:\n  - table: logs\n    columns: [user_id]\n    parentTable: users\n    parentColumns: [id]\n"}),
                  ("json", {".tbls.yml": "dsn: json://s.json\n", "s.json": '{"name":"x","tables":[{"name":"t","type":"T","columns":[]}]}'}),
                  ("nocfg", {})]:
    case(f"extcat-{nm}", ["cat", "arg1"], files, env=E, extra=lambda d: mkbin(d, "tbls-cat", CAT))
case("extcat-dsnflag", ["cat", "--dsn", SQ], env=E, extra=lambda d: mkbin(d, "tbls-cat", CAT))
case("extcat-baddsn", ["cat"], {".tbls.yml": "dsn: pg://x:y@127.0.0.1:1/z?sslmode=disable\n"}, env=E, extra=lambda d: mkbin(d, "tbls-cat", CAT))
case("extcat-when", ["cat", "--when", "false"], {".tbls.yml": f"dsn: {SQ}\n"}, env=E, extra=lambda d: mkbin(d, "tbls-cat", CAT))
case("extcat-complete", ["__complete", "cat", ""], env=E, extra=lambda d: mkbin(d, "tbls-cat", "#!/bin/sh\necho \"x\ty\"\necho ':4'\n"))
summary()
