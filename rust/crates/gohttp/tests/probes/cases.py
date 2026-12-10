import json, sys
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
         "rht_ms": kw.pop("rht_ms", 0)}
    assert not kw, kw
    cases.append(c)
def tlsc(name, addr, **kw):
    c = {"name": name, "kind": "tls", "addr": addr, "roots": kw.pop("roots", ["ca.pem"]),
         "insecure": kw.pop("insecure", False), "server_name": kw.pop("server_name", ""),
         "client_cert": kw.pop("client_cert", None), "alpn": kw.pop("alpn", []),
         "min": kw.pop("min", 0), "max": kw.pop("max", 0), "state": kw.pop("state", False)}
    assert not kw, kw
    cases.append(c)

P = "http://127.0.0.1:{plain}"
# --- basic HTTP
http("get-echo", P + "/echo")
http("get-echo-query", P + "/echo?a=1&b=%20x#frag")
http("get-json", P + "/json")
http("head", P + "/head", method="HEAD")
http("post-body", P + "/echo", method="POST", body='{"k":"v"}', headers=[["Content-Type", "application/json"]])
http("post-empty", P + "/echo", method="POST")
http("put-empty", P + "/echo", method="PUT")
http("delete", P + "/echo", method="DELETE")
http("custom-headers", P + "/echo", headers=[["x-b", "2"], ["X-A", " 1 "], ["x-a", "3"], ["User-Agent", "tbls-test/1"], ["Accept", "*/*"]])
http("empty-ua", P + "/echo", headers=[["User-Agent", ""]])
http("accept-encoding-set", P + "/gzip", headers=[["Accept-Encoding", "gzip"]])
http("range-no-gzip", P + "/gzip", headers=[["Range", "bytes=0-"]])
http("host-override", P + "/echo", host="example.org:8080")
http("userinfo-basic", "http://user:p%40ss@127.0.0.1:{plain}/echo")
http("userinfo-noauth-override", "http://user:pass@127.0.0.1:{plain}/echo", headers=[["Authorization", "Bearer t"]])
http("status-404", P + "/status/404")
http("status-500", P + "/status/500")
http("notfound", P + "/nope")
http("keepalive-reuse", P + "/conn-id", repeat=3)
http("no-keepalive", P + "/conn-id", repeat=2, disable_keep_alives=True)
http("conn-close-hdr", P + "/conn-id", repeat=2, headers=[["Connection", "close"]])
http("encoded-path", P + "/echo/%2Fa%20b?q=%zz")
http("trailing-colon-port", "http://127.0.0.1:8080:/echo")
# --- gzip
http("gzip", P + "/gzip")
http("gzip-multi", P + "/gzip-multi")
http("gzip-badcrc", P + "/gzip-badcrc")
http("gzip-trunc", P + "/gzip-trunc")
http("gzip-chunked", P + "/gzip-chunked")
http("gzip-disabled", P + "/gzip", disable_compression=True)
for r in ["gzip-badheader", "gzip-empty", "gzip-uppercase"]:
    http("raw-" + r, P + "/raw/" + r)
# --- raw response parsing
for r in ["bad-status-line", "bad-code", "short-code", "bad-version", "no-colon", "space-key", "bad-key",
          "bad-value", "bad-cl", "neg-cl", "empty-cl", "multi-cl", "multi-cl-same", "te-gzip", "te-multi",
          "te-http10", "short-body", "until-close", "until-close11", "chunk-ok", "chunk-bad-hex",
          "chunk-empty-hex", "chunk-big-hex", "chunk-bare-lf", "chunk-cr", "chunk-trunc", "chunk-bad-end",
          "chunk-no-trailer-end", "eof", "partial-status", "partial-headers", "initial-space", "continuation",
          "continue-100", "status-204-cl", "status-304", "http10-ka", "code-only", "spaces-status", "pragma",
          "conn-close", "lf-only", "dup-headers", "status-999", "http2-version", "http-1-2", "non-ascii-header"]:
    http("raw-" + r, P + "/raw/" + r)
http("raw-head-short-body", P + "/raw/short-body", method="HEAD")
# --- redirects
http("redirect-3", P + "/redirect/3")
http("redirect-10", P + "/redirect/9")
http("redirect-11", P + "/redirect/10")
http("redirect-loop", P + "/loop")
http("redirect-noloc", P + "/noloc")
http("redirect-badloc", P + "/badloc")
http("redirect-303-post", P + "/303", method="POST", body="data", headers=[["Content-Type", "text/plain"]])
http("redirect-307-post", P + "/307", method="POST", body="data", headers=[["Content-Type", "text/plain"]])
http("redirect-308-get", P + "/308")
http("redirect-relative", P + "/relative/a/b?y=2")
http("redirect-cross-host-auth", P + "/abs-redirect?plain2", headers=[["Authorization", "secret"], ["X-Keep", "1"], ["Cookie", "c=1"]])
http("redirect-userinfo", "http://u:p@127.0.0.1:{plain}/redirect/1")
http("redirect-to-https", P + "/abs-redirect?tls_good")
http("redirect-host-override", P + "/redirect/1", host="example.org")
http("redirect-referer-explicit", P + "/redirect/1", headers=[["Referer", "http://ref.example/"]])
# --- request errors
http("bad-scheme", "ftp://127.0.0.1:{plain}/x")
http("no-scheme", "127.0.0.1:{plain}/x")
http("no-host", "http:///path")
http("bad-url", "http://[::1/x")
http("bad-url-escape", "http://127.0.0.1:{plain}/%zz")
http("bad-method", P + "/echo", method="GE T")
http("bad-header-name", P + "/echo", headers=[["Bad Name", "v"]])
http("bad-header-value", P + "/echo", headers=[["X-Bad", "a\nb"]])
http("refused", "http://127.0.0.1:{refused}/")
http("refused-v6", "http://[::1]:{refused}/")
http("close-on-connect", "http://127.0.0.1:{close}/")
http("reset-on-request", "http://127.0.0.1:{reset}/")
http("https-reset", "https://127.0.0.1:{reset}/")
http("garbage-server", "http://127.0.0.1:{garbage}/")
http("bad-port", "http://127.0.0.1:99999/")
http("method-lower", P + "/echo", method="get")
# --- timeouts
http("timeout-headers", P + "/slow-headers", timeout_ms=500)
http("timeout-body", P + "/slow-body", timeout_ms=700)
http("timeout-ok", P + "/json", timeout_ms=5000)
# --- Transport.ResponseHeaderTimeout
http("rht-fires", P + "/slow-headers", rht_ms=300)
http("rht-ok", P + "/json", rht_ms=2000)
http("rht-client-timeout-first", P + "/slow-headers", rht_ms=1200, timeout_ms=300)
http("rht-before-client-timeout", P + "/slow-headers", rht_ms=300, timeout_ms=3000)
http("rht-slow-body-ok", P + "/slow-body", rht_ms=500)
http("rht-https-fires", "https://127.0.0.1:{tls_good}/slow-headers", rht_ms=300)
http("rht-redirect-then-fires", P + "/redirect-slow", rht_ms=300)
http("rht-keepalive", P + "/conn-id", rht_ms=1000, repeat=2)
# --- TLS via HTTP
for n in ["tls_good", "tls_chain", "tls_nochain", "tls_wronghost", "tls_expired", "tls_notyet", "tls_selfsigned",
          "tls_ecdsa", "tls_ed25519", "tls_cnonly", "tls12"]:
    http("https-" + n, "https://127.0.0.1:{%s}/echo" % n)
http("https-localhost-name", "https://localhost:{tls_good}/echo")
http("https-v6", "https://[::1]:{tls_good}/echo")
http("https-servername-override", "https://127.0.0.1:{tls_wronghost}/echo", server_name="www.other.example")
http("https-servername-bad", "https://127.0.0.1:{tls_good}/echo", server_name="nothere.example")
http("https-insecure-selfsigned", "https://127.0.0.1:{tls_selfsigned}/echo", insecure=True)
http("https-insecure-expired", "https://127.0.0.1:{tls_expired}/json", insecure=True)
http("https-decoy-root", "https://127.0.0.1:{tls_good}/echo", roots=["decoy_ca.pem"])
http("https-other-root", "https://127.0.0.1:{tls_good}/echo", roots=["other_ca.pem"])
http("https-both-roots", "https://127.0.0.1:{tls_good}/echo", roots=["decoy_ca.pem", "ca.pem"])
http("https-inter-as-root", "https://127.0.0.1:{tls_nochain}/echo", roots=["inter.pem"])
http("https-system-roots", "https://127.0.0.1:{tls_good}/echo", roots=None)
http("https-empty-roots", "https://127.0.0.1:{tls_good}/echo", roots=[])
http("https-clientauth-none", "https://127.0.0.1:{tls_clientauth}/echo")
http("https-clientauth-ok", "https://127.0.0.1:{tls_clientauth}/echo", client_cert="client")
http("https-clientauth-ec", "https://127.0.0.1:{tls_clientauth}/echo", client_cert="client_ec")
http("https-clientauth-other", "https://127.0.0.1:{tls_clientauth}/echo", client_cert="client_other")
http("https-garbage", "https://127.0.0.1:{garbage}/")
http("https-alert", "https://127.0.0.1:{alert}/")
http("https-close", "https://127.0.0.1:{close}/")
http("https-refused", "https://127.0.0.1:{refused}/")
http("https-gzip", "https://127.0.0.1:{tls_good}/gzip")
http("https-keepalive", "https://127.0.0.1:{tls_good}/conn-id", repeat=3)
http("https-raw-short-body", "https://127.0.0.1:{tls_good}/raw/short-body")
http("https-raw-until-close", "https://127.0.0.1:{tls_good}/raw/until-close")
http("https-raw-eof", "https://127.0.0.1:{tls_good}/raw/eof")
# --- proxies (targets are not loopback names, which ProxyFromEnvironment never proxies)
def px(http_p="", https_p="", no="", cgi=False):
    return {"http": http_p, "https": https_p, "no": no, "cgi": cgi}
Q = "http://proxied.test:{plain}"
QS = "https://proxied.test:{tls_good}"
http("proxy-http", Q + "/echo", proxy=px("http://127.0.0.1:{proxy}"))
http("proxy-http-noscheme", Q + "/echo", proxy=px("127.0.0.1:{proxy}"))
http("proxy-http-auth", Q + "/echo?q=1", proxy=px("http://user:pass@127.0.0.1:{proxy_auth}"))
http("proxy-http-auth-escaped", Q + "/echo", proxy=px("http://us%20er:p%3Ass@127.0.0.1:{proxy_auth}"))
http("proxy-http-noauth", Q + "/echo", proxy=px("http://127.0.0.1:{proxy_auth}"))
http("proxy-http-userinfo-target", "http://a:b@proxied.test:{plain}/echo", proxy=px("http://127.0.0.1:{proxy}"))
http("proxy-http-default-port", "http://proxied.test/echo", proxy=px("http://127.0.0.1:{proxy}"))
http("proxy-connect", QS + "/echo", proxy=px(https_p="http://127.0.0.1:{proxy}"))
http("proxy-connect-auth", QS + "/echo", proxy=px(https_p="http://user:pass@127.0.0.1:{proxy_auth}"))
http("proxy-connect-noauth", QS + "/echo", proxy=px(https_p="http://127.0.0.1:{proxy_auth}"))
http("proxy-connect-deny", QS + "/echo", proxy=px(https_p="http://127.0.0.1:{proxy_deny}"))
http("proxy-connect-badcert", "https://proxied.test:{tls_wronghost}/echo", proxy=px(https_p="http://127.0.0.1:{proxy}"))
http("proxy-connect-keepalive", "https://proxied.test:{tls_good}/conn-id", proxy=px(https_p="http://127.0.0.1:{proxy}"), repeat=2)
http("proxy-refused", Q + "/echo", proxy=px("http://127.0.0.1:{refused}"))
http("proxy-connect-refused", QS + "/echo", proxy=px(https_p="http://127.0.0.1:{refused}"))
http("proxy-https-proxy", Q + "/echo", proxy=px("https://localhost:{tls_proxy}"))
http("proxy-https-proxy-badcert", Q + "/echo", proxy=px("https://127.0.0.1:{tls_wronghost}"))
http("proxy-https-proxy-connect", QS + "/echo", proxy=px(https_p="https://localhost:{tls_proxy}"))
http("proxy-cgi", Q + "/echo", proxy=px("http://127.0.0.1:{proxy}", cgi=True))
http("proxy-cgi-https", QS + "/json", proxy=px("http://127.0.0.1:{proxy}", "http://127.0.0.1:{proxy}", cgi=True))
http("proxy-loopback-bypass", P + "/echo", proxy=px("http://127.0.0.1:{proxy}"))
http("proxy-localhost-bypass", "http://localhost:{plain}/echo", proxy=px("http://127.0.0.1:{proxy}"))
http("proxy-noproxy-other", Q + "/echo", proxy=px("http://127.0.0.1:{proxy}", no="example.com,.other.test,10.0.0.0/8"))
http("proxy-noproxy-port-mismatch", Q + "/echo", proxy=px("http://127.0.0.1:{proxy}", no="proxied.test:1"))
http("proxy-socks", Q + "/echo", proxy=px("socks5://127.0.0.1:{proxy}"), timeout_ms=1500)
http("proxy-https-target-only-http", QS + "/json", proxy=px("http://127.0.0.1:{proxy}"))
http("proxy-garbage", Q + "/echo", proxy=px("http://127.0.0.1:{garbage}"))
http("proxy-close", Q + "/echo", proxy=px("http://127.0.0.1:{close}"))
http("proxy-reset", Q + "/echo", proxy=px("http://127.0.0.1:{reset}"))
http("proxy-connect-garbage", QS + "/echo", proxy=px(https_p="http://127.0.0.1:{garbage}"))
http("proxy-connect-close", QS + "/echo", proxy=px(https_p="http://127.0.0.1:{close}"))
http("proxy-connect-400", QS + "/echo", proxy=px(https_p="http://127.0.0.1:{http400}"))
http("proxy-bad-url", Q + "/echo", proxy=px("http://[::1"))
http("https-to-http400", "https://127.0.0.1:{http400}/")
# --- raw TLS (tls.Dial)
E = "127.0.0.1:{echo_tls}"
tlsc("tls-echo", E)
tlsc("tls-echo-localhost", "localhost:{echo_tls}")
tlsc("tls-echo-v6", "[::1]:{echo_tls}")
tlsc("tls-echo-wrongname", E, server_name="db.example")
tlsc("tls-echo-insecure-noname", E, insecure=True)
tlsc("tls-echo-system", E, roots=None)
tlsc("tls-echo-alpn", "127.0.0.1:{echo_tls_alpn}", alpn=["mongodb", "proto-a"])
tlsc("tls-echo-alpn-none", "127.0.0.1:{echo_tls_alpn}", alpn=["x"])
tlsc("tls-echo-alpn-client-only", E, alpn=["mongodb"])
tlsc("tls-echo-clientauth-none", "127.0.0.1:{echo_tls_clientauth}")
tlsc("tls-echo-clientauth-ok", "127.0.0.1:{echo_tls_clientauth}", client_cert="client")
tlsc("tls-echo-clientauth-other", "127.0.0.1:{echo_tls_clientauth}", client_cert="client_other")
tlsc("tls-echo12", "127.0.0.1:{echo_tls12}")
tlsc("tls-echo12-max12", E, max=0x0303)
tlsc("tls-echo-min13-on12", "127.0.0.1:{echo_tls12}", min=0x0304)
tlsc("tls-plain", "127.0.0.1:{echo_plain}")
tlsc("tls-garbage", "127.0.0.1:{garbage}")
tlsc("tls-alert", "127.0.0.1:{alert}")
tlsc("tls-close", "127.0.0.1:{close}")
tlsc("tls-reset", "127.0.0.1:{reset}")
tlsc("tls-refused", "127.0.0.1:{refused}")
tlsc("tls-missing-port", "127.0.0.1")
# --- ConnectionState: stapled OCSP response and verified chains
tlsc("state-echo", E, state=True)
tlsc("state-ocsp13", "127.0.0.1:{echo_tls_ocsp}", state=True)
tlsc("state-ocsp12", "127.0.0.1:{echo_tls12_ocsp}", state=True)
tlsc("state-ocsp-chain", "127.0.0.1:{echo_tls_chain_ocsp}", state=True)
tlsc("state-ocsp-chain-both-roots", "127.0.0.1:{echo_tls_chain_ocsp}", roots=["decoy_ca.pem", "ca.pem", "inter.pem"], state=True)
tlsc("state-ocsp-insecure", "127.0.0.1:{echo_tls_ocsp}", insecure=True, state=True)
tlsc("state-inter-root", "127.0.0.1:{echo_tls_chain_ocsp}", roots=["inter.pem"], state=True)
json.dump(cases, sys.stdout, indent=1)
