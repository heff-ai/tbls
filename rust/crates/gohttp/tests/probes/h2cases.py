import json, sys
# HTTP/2 client cases against Go's net/http server (probes/h2server.go.txt):
# {h2tls} negotiates h2, {h1tls} has HTTP/2 disabled.
cases = []
def http(name, url, **kw):
    c = {"name": name, "kind": "http", "method": kw.pop("method", "GET"), "url": url,
         "headers": kw.pop("headers", []), "body": kw.pop("body", None),
         "timeout_ms": kw.pop("timeout_ms", 0), "roots": kw.pop("roots", ["ca.pem"]),
         "insecure": kw.pop("insecure", False), "server_name": kw.pop("server_name", ""),
         "client_cert": kw.pop("client_cert", None), "proxy": kw.pop("proxy", None),
         "disable_compression": kw.pop("disable_compression", False),
         "disable_keep_alives": kw.pop("disable_keep_alives", False),
         "repeat": kw.pop("repeat", 1), "host": kw.pop("host", ""),
         "rht_ms": kw.pop("rht_ms", 0), "no_force_h2": kw.pop("no_force_h2", False)}
    assert not kw, kw
    cases.append(c)

for srv in ["h2tls", "h1tls"]:
    B = "https://127.0.0.1:{%s}" % srv
    p = srv + "-"
    http(p + "get-echo", B + "/echo?a=1&b=%20x")
    http(p + "localhost", "https://localhost:{%s}/echo" % srv)
    http(p + "json", B + "/json")
    http(p + "post", B + "/echo", method="POST", body='{"k":"v"}', headers=[["Content-Type", "application/json"]])
    http(p + "post-empty", B + "/echo", method="POST")
    http(p + "put-empty", B + "/echo", method="PUT")
    http(p + "delete", B + "/echo", method="DELETE")
    http(p + "head", B + "/head", method="HEAD")
    http(p + "get-head-path", B + "/head")
    http(p + "headers", B + "/echo", headers=[["x-b", "2"], ["X-A", " 1 "], ["x-a", "3"], ["Accept", "*/*"]])
    http(p + "ua", B + "/echo", headers=[["User-Agent", "tbls-test/1"]])
    http(p + "ua-empty", B + "/echo", headers=[["User-Agent", ""]])
    http(p + "ua-two", B + "/echo", headers=[["User-Agent", "one"], ["User-Agent", "two"]])
    http(p + "host-override", B + "/echo", host="example.org:8443")
    http(p + "userinfo", "https://user:p%%40ss@127.0.0.1:{%s}/echo" % srv)
    http(p + "cookies", B + "/cookies", headers=[["Cookie", "a=1; b=2;c=3"], ["Cookie", "d=4"]])
    http(p + "accept-encoding-set", B + "/gzip", headers=[["Accept-Encoding", "gzip"]])
    http(p + "accept-encoding-empty", B + "/gzip", headers=[["Accept-Encoding", ""]])
    http(p + "gzip", B + "/gzip")
    http(p + "gzip-disabled", B + "/gzip", disable_compression=True)
    http(p + "gzip-bad", B + "/gzip-bad")
    http(p + "range", B + "/gzip", headers=[["Range", "bytes=0-"]])
    for code in [201, 204, 304, 404, 500, 418]:
        http(p + "status-%d" % code, B + "/status/%d" % code)
    http(p + "odd-status", B + "/odd-status")
    http(p + "notfound", B + "/nope")
    http(p + "empty", B + "/empty")
    http(p + "cl-only", B + "/cl-only")
    http(p + "conn-close-resp", B + "/conn-close", repeat=2)
    http(p + "big", B + "/big")
    http(p + "big-post", B + "/big-post", method="POST", body="x" * (200 * 1024))
    http(p + "keepalive", B + "/conn", repeat=3)
    http(p + "no-keepalive", B + "/conn", repeat=2, disable_keep_alives=True)
    http(p + "redirect", B + "/redirect/3")
    http(p + "redirect-post", B + "/redirect/1", method="POST", body="data")
    http(p + "trailer", B + "/trailer")
    http(p + "early-hints", B + "/early")
    http(p + "timeout-headers", B + "/slow-headers", timeout_ms=500)
    http(p + "timeout-body", B + "/slow-body", timeout_ms=700)
    http(p + "rht", B + "/slow-headers", rht_ms=300)
    http(p + "rht-ok", B + "/json", rht_ms=2000)
    http(p + "slow-body-ok", B + "/slow-body")
    http(p + "no-force-h2", B + "/conn", no_force_h2=True)
    http(p + "no-force-h2-echo", B + "/echo", no_force_h2=True)
    http(p + "wrong-root", B + "/echo", roots=["other_ca.pem"])
    http(p + "insecure", B + "/conn", insecure=True)
# Adversarial cases added by the independent verification (2026-12-10): connection-specific
# request headers, Te, invalid Host values, header limits, method/body shapes,
# ResponseHeaderTimeout with bodies and reuse, HEAD/redirect combinations.
for srv in ["h2tls", "h1tls"]:
    B = "https://127.0.0.1:{%s}" % srv
    p = "x-" + srv + "-"
    http(p + "te-gzip", B + "/echo", headers=[["Te", "gzip"]])
    http(p + "te-trailers", B + "/echo", headers=[["Te", "trailers"]])
    http(p + "conn-upgrade", B + "/echo", headers=[["Connection", "upgrade"]])
    http(p + "conn-keepalive", B + "/echo", headers=[["Connection", "keep-alive"]])
    http(p + "conn-close", B + "/conn", headers=[["Connection", "close"]], repeat=2)
    http(p + "upgrade", B + "/echo", headers=[["Upgrade", "websocket"]])
    http(p + "te-chunked-req", B + "/echo", method="POST", body="abc", headers=[["Transfer-Encoding", "chunked"]])
    http(p + "keep-alive-hdr", B + "/echo", headers=[["Keep-Alive", "timeout=5"]])
    http(p + "proxy-conn-hdr", B + "/echo", headers=[["Proxy-Connection", "keep-alive"]])
    http(p + "del-value", B + "/echo", headers=[["X-Bad", "a\x7fb"]])
    http(p + "utf8-value", B + "/echo", headers=[["X-U", "café"]])
    http(p + "host-upper", B + "/echo", host="EXAMPLE.org")
    http(p + "host-bad", B + "/echo", host="exa mple.org")
    http(p + "host-ipv6", B + "/echo", host="[::1]:443")
    http(p + "method-lower", B + "/echo", method="get")
    http(p + "method-custom", B + "/echo", method="PROPFIND")
    http(p + "get-body", B + "/echo", body="getbody")
    http(p + "head-big", B + "/big", method="HEAD")
    http(p + "rht-post", B + "/slow-headers", method="POST", body="x"*70000, rht_ms=300)
    http(p + "rht-repeat", B + "/conn", rht_ms=1000, repeat=3)
    http(p + "rht-then-ok", B + "/slow-headers", rht_ms=2500)
    http(p + "timeout-big", B + "/big", timeout_ms=5000)
    http(p + "gzip-nocompress-range", B + "/gzip", disable_compression=True, headers=[["Range", "bytes=0-3"]])
    http(p + "status-103-only", B + "/early", disable_compression=True)
    http(p + "redirect-head", B + "/redirect/2", method="HEAD")
    http(p + "redirect-307-like-post", B + "/redirect/0", method="PUT", body="put")
    http(p + "empty-header-value", B + "/echo", headers=[["X-Empty", ""]])
    http(p + "many-headers", B + "/echo", headers=[["X-H%d" % i, "v" * 50] for i in range(60)])
    http(p + "long-header", B + "/echo", headers=[["X-Long", "L" * 20000]])
    http(p + "cookie-merge", B + "/cookies", headers=[["Cookie", "a=1"], ["Cookie", "b=2"], ["Cookie", "c=3"]])
    http(p + "auth-userinfo-override", "https://u:p@127.0.0.1:{%s}/echo" % srv, headers=[["Authorization", "Bearer t"]])
    http(p + "path-encoded", B + "/echo/%2Fa%20b?q=%zz")
    http(p + "query-only", "https://127.0.0.1:{%s}?x=1" % srv)
    http(p + "servername-localhost", B + "/conn", server_name="localhost")
    http(p + "insecure-nokeepalive", B + "/conn", insecure=True, disable_keep_alives=True, repeat=2)
json.dump(cases, sys.stdout, indent=1)
