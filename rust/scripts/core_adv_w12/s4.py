import sys, os, threading, http.server, functools, json, subprocess; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import case, summary, GO, WORK
SQ = "sq://@D/testdb.sqlite3"
def y(body): return {".tbls.yml": body}
# YAML forms
case("y-anchor-merge", ["out", "-t", "config"], y(f"dsn: {SQ}\nbase: &b\n  adjust: true\n  number: true\nformat:\n  <<: *b\n  sort: true\ner: &e {{format: mermaid, comment: true}}\n"))
case("y-flow", ["out", "-t", "config"], y(f"{{dsn: '{SQ}', docPath: d, format: {{adjust: true}}, include: [posts, users], labels: [x, y]}}\n"))
case("y-crlf", ["ls"], y(f"dsn: {SQ}\r\nexclude:\r\n  - logs\r\n"))
case("y-bom", ["ls"], {".tbls.yml": b"\xef\xbb\xbf" + f"dsn: {SQ}\n".encode()})
case("y-multidoc", ["ls"], y(f"dsn: {SQ}\n---\ndsn: json://nope\n"))
case("y-comments-quoted", ["out", "-t", "config"], y(f"# c\n\"dsn\": \"{SQ}\" # trailing\n'name': 'it''s'\ndesc: >\n  folded\n  text\n\n  para\n"))
case("y-tabs", ["ls"], y(f"dsn: {SQ}\nexclude:\n\t- logs\n"))
case("y-unknown-key", ["ls"], y(f"dsn: {SQ}\nnosuchkey: 1\n"))
case("y-wrong-type", ["ls"], y(f"dsn: {SQ}\ninclude: notalist\n"))
case("y-null-values", ["out", "-t", "config"], y(f"dsn: {SQ}\nname: ~\nformat: null\ninclude: []\n"))
case("y-empty-file", ["ls"], y(""), env={"TBLS_DSN": SQ})
case("y-int-name", ["out", "-t", "config"], y(f"dsn: {SQ}\nname: 0x1F\ndesc: 1e3\nlabels: [yes, no, on, 1.5, null]\n"))
case("y-dict-nonstr", ["out", "-t", "config"], y(f"dsn: {SQ}\ndict:\n  Tables: 1\n  Columns: true\n"))
case("y-env-default-forms", ["out", "-t", "config"], y(f"dsn: {SQ}\nname: '${{A:-x}}-${{B-y}}-${{C:=z}}-${{D:?}}'\n"), env={"B": ""})
case("y-env-substr", ["out", "-t", "config"], y(f"dsn: {SQ}\nname: '${{LONG:2:3}} ${{LONG: -3}} ${{#LONG}}'\n"), env={"LONG": "abcdefgh"})
case("y-env-dsn-ref", ["ls"], y("dsn: ${TBLS_TEST_DSN}\n"), env={"TBLS_TEST_DSN": SQ})
case("y-env-missing", ["ls"], y("dsn: ${NOPE}\n"))
case("y-deep-nest", ["ls"], y(f"dsn: {SQ}\nx: " + "[" * 200 + "]" * 200 + "\n"))
case("y-dup-key", ["ls"], y(f"dsn: {SQ}\ndsn: {SQ}\n"))
case("y-tls-unsupported", ["ls"], y(f"dsn:\n  url: {SQ}\n  tls:\n    verify: false\n"))
case("y-tls-empty", ["ls"], y(f"dsn:\n  url: {SQ}\n  tls: {{}}\n"))
case("y-headers-sq", ["ls"], y(f"dsn:\n  url: {SQ}\n  headers:\n    X-A: b\n"))
# http source
srvroot = os.path.join(WORK, "srv"); os.makedirs(srvroot, exist_ok=True)
subprocess.run([GO, "out", "sq:///home/user/tbls/rust/app-cases/files/testdata/testdb.sqlite3", "-t", "json", "-o", srvroot + "/s.json"], env={"PATH": "/usr/bin:/bin", "HOME": WORK})
open(srvroot + "/bad.json", "w").write("{not json")
seen = []
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        seen.append((self.path, self.headers.get("Authorization"), self.headers.get("X-Custom"), self.headers.get("User-Agent")))
        if self.path.startswith("/redir"):
            self.send_response(302); self.send_header("Location", "/s.json"); self.end_headers(); return
        if self.path.startswith("/500"):
            self.send_response(500); self.end_headers(); self.wfile.write(b"boom"); return
        return super().do_GET()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(H, directory=srvroot))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
U = f"http://127.0.0.1:{port}"
case("http-ls", ["ls", "--dsn", f"{U}/s.json"])
case("http-doc", ["doc", f"{U}/s.json", "d"])
case("http-redirect", ["ls", "--dsn", f"{U}/redir"])
case("http-500", ["ls", "--dsn", f"{U}/500"])
case("http-404", ["ls", "--dsn", f"{U}/nope.json"])
case("http-bad", ["ls", "--dsn", f"{U}/bad.json"])
case("http-headers", ["ls"], y(f"dsn:\n  url: {U}/s.json\n  headers:\n    Authorization: Bearer abc\n    X-Custom: ${{XC}}\n"), env={"XC": "v1"})
case("http-userinfo", ["ls", "--dsn", f"http://u:p@127.0.0.1:{port}/s.json"])
case("http-query", ["ls", "--dsn", f"{U}/s.json?x=1&y=%20"])
case("http-refused", ["ls", "--dsn", "http://127.0.0.1:1/s.json"])
case("https-plain-port", ["ls", "--dsn", f"https://127.0.0.1:{port}/s.json"])
# external subcommand
def mkbin(d, name, body):
    os.makedirs(d + "/bin", exist_ok=True)
    p = f"{d}/bin/{name}"; open(p, "w").write(body); os.chmod(p, 0o755)
ECHO = "#!/bin/sh\necho \"args=$*\"\necho \"dsn=$TBLS_DSN cfg=$TBLS_CONFIG_PATH\"\nprintf '%s' \"$TBLS_SCHEMA\" | tr -d 0-9; echo\nexit 3\n"
case("ext-sub", ["hello", "a", "--b", "c"], y(f"dsn: {SQ}\n"), env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-hello", ECHO))
case("ext-sub-dsnflag", ["hello", "--dsn", "x://y"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-hello", ECHO))
case("ext-sub-cfgflag", ["hello", "-c", "c.yml", "z"], {"c.yml": f"dsn: {SQ}\n"}, env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-hello", ECHO))
case("ext-sub-noexec", ["hello"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: (mkbin(d, "tbls-hello", ECHO), os.chmod(d + "/bin/tbls-hello", 0o644)))
case("ext-sub-help", ["help", "hello"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-hello", ECHO))
case("ext-sub-listed", ["--help"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-hello", ECHO))
DRV = "#!/bin/sh\ncat <<'J'\n{\"name\":\"ext\",\"tables\":[{\"name\":\"t1\",\"type\":\"TABLE\",\"columns\":[{\"name\":\"id\",\"type\":\"int\",\"nullable\":false}]}],\"driver\":{\"name\":\"foo\"}}\nJ\n"
case("ext-drv", ["out", "-t", "md", "foo://bar/baz?x=1"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-driver-foo", DRV))
case("ext-drv-doc", ["doc", "foo://bar", "d"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-driver-foo", DRV))
case("ext-drv-fail", ["ls", "--dsn", "foo://bar"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-driver-foo", "#!/bin/sh\necho oops >&2\nexit 4\n"))
case("ext-drv-badjson", ["ls", "--dsn", "foo://bar"], env={"PATH": "@D/bin:/usr/bin:/bin"}, extra=lambda d: mkbin(d, "tbls-driver-foo", "#!/bin/sh\necho '{bad'\n"))
case("ext-drv-missing", ["ls", "--dsn", "nodrv://bar"])
summary()
print("http requests seen:", len(seen), [s for s in dict.fromkeys(seen)][:20])
