"""HTTP responses, proxies (environment), redirects with dsn.headers, and host names /
addresses (crates/gonet) through `out -t json http(s)://...` and a few driver DSNs.
Run: W12_WORK=<scratch> python3 -I t3.py"""
import gzip, os, socket, sys, threading
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import H, PKI, WWW, setup, raw_server, read_request, s_server
import pki

setup()
if not os.path.exists(os.path.join(PKI, "named.pem")):
    pki.cert(PKI, "named", "rsa2048", "ca", pki.LEAF[:3] + ["subjectAltName=DNS:w12.example,DNS:localhost"])
    pki.chain(PKI, "named", ["named"])
SCHEMA = open(os.path.join(WWW, "schema.json"), "rb").read()
CA = {"SSL_CERT_FILE": os.path.join(PKI, "ca.pem")}

import re
UNSOL = re.compile(rb"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d Unsolicited response received on idle HTTP channel starting with [^\n]*\n")

LOGTIME = re.compile(rb"(?m)^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ")

def unsolicited(x):
    """net/http's readLoop logs bytes found after a response on an idle keep-alive connection
    (`Unsolicited response received on idle HTTP channel ...`, standard logger): only the
    clock second of the log line may differ between the two runs."""
    return (x[0], x[1], LOGTIME.sub(b"T ", x[2]), x[3])

def ok_head(extra=b"", body=SCHEMA):
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n" % (len(body), extra)

def respond(raw):
    def h(c, n):
        read_request(c)
        c.sendall(raw(n) if callable(raw) else raw)
    return h

def http(name, raw, path="/schema.json", env=None, host="127.0.0.1", args=None, files=None, norm=None):
    with raw_server(respond(raw)) as port:
        url = f"http://{host}:{port}{path}"
        H.case("t3-" + name, args(url) if args else ["out", "-t", "json", url], env=env, files=files, norm=norm)

# --- responses -------------------------------------------------------------------------
chunks = b"".join(b"%x\r\n%s\r\n" % (len(SCHEMA[i:i + 999]), SCHEMA[i:i + 999]) for i in range(0, len(SCHEMA), 999))
http("chunked-trailer", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n" + chunks + b"0\r\nX-T: v\r\n\r\n")
http("chunked-ext", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks.replace(b"\r\n", b";ext=1\r\n", 1) + b"0\r\n\r\n")
gz = gzip.compress(SCHEMA)
http("gzip-unasked", ok_head(b"Content-Encoding: gzip\r\n", gz) + gz)
http("gzip-upper", ok_head(b"Content-Encoding: GZIP\r\n", gz) + gz)
http("deflate", ok_head(b"Content-Encoding: deflate\r\n", gz) + gz)
http("http10-close", b"HTTP/1.0 200 OK\r\n\r\n" + SCHEMA)
http("short-body", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (len(SCHEMA) + 10) + SCHEMA)
http("long-body", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (len(SCHEMA) - 10) + SCHEMA, norm=unsolicited)
http("unsolicited-408", ok_head() + SCHEMA + b"HTTP/1.1 408 Request Timeout\r\n\r\n", norm=unsolicited)
http("unsolicited-binary", ok_head() + SCHEMA + b"\xff\x00\xe9\xe4\xb8\xadx\"\\", norm=unsolicited,
     env={"TZ": "Asia/Tokyo"})
# More stray bytes than one read: Go shows what its 4096-byte bufio buffer holds, which
# depends on how the JSON decoder's reads bypassed it; the port shows the rest of its last
# read (W12-net ledger: same line, the quoted prefix may be shorter). Compared up to 1 KiB.
QUOTED = re.compile(rb'(starting with "[^"]{0,1024})[^"]*(")')
http("unsolicited-big", ok_head() + SCHEMA + b"z" * 9000,
     norm=lambda x: unsolicited((x[0], x[1], QUOTED.sub(rb"\1...\2", x[2]), x[3])))
http("status-404", b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found")
http("status-500-json", ok_head(body=b'{"error":1}').replace(b"200 OK", b"500 Internal Server Error") + b'{"error":1}')
http("status-204", b"HTTP/1.1 204 No Content\r\n\r\n")
http("early-hints", b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n" + ok_head() + SCHEMA)
http("continue-100", b"HTTP/1.1 100 Continue\r\n\r\n" + ok_head() + SCHEMA)
http("bom", ok_head(body=b"\xef\xbb\xbf" + SCHEMA) + b"\xef\xbb\xbf" + SCHEMA)
http("big-header-1mb", ok_head(b"X-Big: " + b"a" * (1 << 20) + b"\r\n") + SCHEMA)
http("big-header-11mb", ok_head(b"X-Big: " + b"a" * (11 << 20) + b"\r\n") + SCHEMA)
http("many-headers", ok_head(b"".join(b"X-H%d: v\r\n" % i for i in range(5000))) + SCHEMA)
http("latin1-reason", b"HTTP/1.1 200 \xe9t\xe9\r\nContent-Length: %d\r\n\r\n" % len(SCHEMA) + SCHEMA)
http("empty-reason", b"HTTP/1.1 200\r\nContent-Length: %d\r\n\r\n" % len(SCHEMA) + SCHEMA)
http("cl-and-te", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n")
http("extra-after-body", ok_head() + SCHEMA + b"HTTP/1.1 200 OK\r\n\r\n", norm=unsolicited)
http("json-trailing-garbage", ok_head(body=SCHEMA + b"garbage") + SCHEMA + b"garbage")
http("json-two-values", ok_head(body=SCHEMA + SCHEMA) + SCHEMA + SCHEMA)
http("close-after-headers", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
# --- redirects and dsn.headers ------------------------------------------------------------
def redirect_case(name, loc_host, code=b"302", hdr_check=True):
    def target(c, n):
        req = read_request(c)
        has = b"\r\nauthorization: bearer w12\r\n" in req.lower()
        if has or not hdr_check:
            c.sendall(ok_head() + SCHEMA)
        else:
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno")
    with raw_server(target) as tport:
        loc = b"http://%s:%d/schema.json" % (loc_host.encode(), tport)
        first = b"HTTP/1.1 " + code + b" Moved\r\nLocation: " + loc + b"\r\nContent-Length: 0\r\n\r\n"
        cfg = "dsn:\n  url: http://127.0.0.1:{P}/start\n  headers:\n    Authorization: Bearer w12\n"
        with raw_server(respond(first)) as port:
            H.case("t3-" + name, ["out", "-t", "json", "-c", "@D/c.yml"],
                   files={"c.yml": cfg.replace("{P}", str(port))})
redirect_case("redir-same-host-other-port", "127.0.0.1")
redirect_case("redir-other-host", "localhost")
redirect_case("redir-307-other-host", "localhost", b"307")
redirect_case("redir-308-same-host", "127.0.0.1", b"308")
# Header values that are unusual but valid.
def echo_header(name, cfg_headers):
    def h(c, n):
        req = read_request(c)
        body = b'{"name":"' + req.split(b"\r\n")[0].replace(b'"', b"'").replace(b"\\", b"/") + b'","tables":[]}'
        hdrs = [l for l in req.split(b"\r\n")[1:] if l and not l.lower().startswith((b"host:", b"user-agent:"))]
        body = b'{"name":' + __import__("json").dumps(b"|".join(sorted(hdrs)).decode("latin-1")).encode() + b',"tables":[]}'
        c.sendall(ok_head(body=body) + body)
    with raw_server(h) as port:
        cfg = f"dsn:\n  url: http://127.0.0.1:{port}/s.json\n  headers:\n" + cfg_headers
        H.case("t3-" + name, ["out", "-t", "json", "-c", "@D/c.yml"], files={"c.yml": cfg})
echo_header("hdr-multi", "    X-A: one\n    x-a: two\n    X-B: ''\n")
echo_header("hdr-host", "    Host: other.example\n")
echo_header("hdr-ua", "    User-Agent: w12/1\n")
echo_header("hdr-accept-encoding", "    Accept-Encoding: identity\n")
echo_header("hdr-utf8", "    X-U: \"hé中\"\n")
echo_header("hdr-space", "    X-S: \"  padded  \"\n")
echo_header("hdr-conn", "    Connection: close\n")
echo_header("hdr-te", "    Transfer-Encoding: chunked\n")
echo_header("hdr-cl", "    Content-Length: 5\n")
echo_header("hdr-bad-name", "    \"X Bad\": v\n")
echo_header("hdr-ctl", "    X-C: \"a\\u0001b\"\n")
echo_header("hdr-number", "    X-N: 12\n")
# --- proxies ---------------------------------------------------------------------------
def proxy_handler(want_auth=None, connect_to=None, connect_status=b"200"):
    def h(c, n):
        req = read_request(c)
        line = req.split(b"\r\n")[0]
        if want_auth and (b"proxy-authorization: " + want_auth).lower() not in req.lower():
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n")
            return
        if line.startswith(b"CONNECT"):
            if connect_status != b"200" or not connect_to:
                c.sendall(b"HTTP/1.1 " + connect_status + b" No\r\nContent-Length: 0\r\n\r\n")
                return
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            up = socket.create_connection(("127.0.0.1", connect_to))
            def pump(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        b.sendall(d)
                except OSError:
                    pass
                finally:
                    try:
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
            t = threading.Thread(target=pump, args=(up, c), daemon=True)
            t.start()
            pump(c, up)
            t.join(5)
            return
        body = b'{"name":' + __import__("json").dumps(line.decode("latin-1")).encode() + b',"tables":[]}'
        c.sendall(ok_head(body=body) + body)
    return h

def proxied(name, env_fn, url="http://w12.example:8080/s.json", handler=None, extra_env=None):
    with raw_server(handler or proxy_handler()) as pport:
        e = env_fn(pport)
        e.update(extra_env or {})
        H.case("t3-" + name, ["out", "-t", "json", url], env=e)

proxied("proxy-http", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}"})
proxied("proxy-http-lower", lambda p: {"http_proxy": f"http://127.0.0.1:{p}"})
proxied("proxy-http-both-cases", lambda p: {"http_proxy": f"http://127.0.0.1:{p}", "HTTP_PROXY": "http://127.0.0.1:1"})
proxied("proxy-noscheme", lambda p: {"HTTP_PROXY": f"127.0.0.1:{p}"})
proxied("proxy-cgi", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "REQUEST_METHOD": "GET"})
proxied("proxy-noproxy-exact", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": "w12.example"})
proxied("proxy-noproxy-dot", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": ".example"})
proxied("proxy-noproxy-suffix", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": "example"})
proxied("proxy-noproxy-star", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": "*"})
proxied("proxy-noproxy-port", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": "w12.example:8080"})
proxied("proxy-noproxy-otherport", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": "w12.example:9090"})
proxied("proxy-noproxy-list", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "no_proxy": " foo, W12.EXAMPLE ,bar"})
proxied("proxy-noproxy-cidr-ip", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": "10.0.0.0/8"},
        url="http://10.1.2.3:8080/s.json")
proxied("proxy-ip-target", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}"}, url="http://10.1.2.3:8080/s.json")
proxied("proxy-loopback-target", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}"}, url="http://127.0.0.2:9/s.json")
proxied("proxy-localhost-target", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}"}, url="http://localhost:9/s.json")
proxied("proxy-auth", lambda p: {"HTTP_PROXY": f"http://u%40x:p%3Aw@127.0.0.1:{p}"},
        handler=proxy_handler(want_auth=b"Basic dUB4OnA6dw=="))
proxied("proxy-auth-missing", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}"}, handler=proxy_handler(want_auth=b"Basic eA=="))
proxied("proxy-https-target-http-proxy-only", lambda p: {"HTTP_PROXY": f"http://127.0.0.1:{p}"}, url="https://w12.example:8443/s.json")
proxied("proxy-badurl", lambda p: {"HTTP_PROXY": "http://[::1"})
proxied("proxy-badscheme", lambda p: {"HTTP_PROXY": f"ftp://127.0.0.1:{p}"})
proxied("proxy-ipv6-literal", lambda p: {"HTTP_PROXY": f"http://[::ffff:127.0.0.1]:{p}"})
with s_server("named") as tls_port:
    proxied("proxy-connect-tls", lambda p: {"HTTPS_PROXY": f"http://127.0.0.1:{p}", **CA},
            url="https://w12.example:8443/schema.json", handler=proxy_handler(connect_to=tls_port))
    proxied("proxy-connect-auth", lambda p: {"HTTPS_PROXY": f"http://a:b@127.0.0.1:{p}", **CA},
            url="https://w12.example:8443/schema.json", handler=proxy_handler(want_auth=b"Basic YTpi", connect_to=tls_port))
    proxied("proxy-connect-407", lambda p: {"HTTPS_PROXY": f"http://127.0.0.1:{p}", **CA},
            url="https://w12.example:8443/schema.json", handler=proxy_handler(want_auth=b"Basic YTpi", connect_to=tls_port))
    proxied("proxy-connect-403", lambda p: {"HTTPS_PROXY": f"http://127.0.0.1:{p}", **CA},
            url="https://w12.example:8443/schema.json", handler=proxy_handler(connect_status=b"403"))
    proxied("proxy-connect-wronghost", lambda p: {"HTTPS_PROXY": f"http://127.0.0.1:{p}", **CA},
            url="https://w12.other:8443/schema.json", handler=proxy_handler(connect_to=tls_port))
    proxied("proxy-connect-noproxy", lambda p: {"HTTPS_PROXY": f"http://127.0.0.1:{p}", "NO_PROXY": "w12.example", **CA},
            url="https://w12.example:8443/schema.json", handler=proxy_handler(connect_to=tls_port))
    proxied("proxy-https-proxy-scheme", lambda p: {"HTTPS_PROXY": f"https://localhost:{tls_port}", **CA},
            url="https://w12.example:8443/schema.json")
# --- host names and addresses (gonet) -------------------------------------------------
def host_case(name, host_fmt, env=None):
    with raw_server(respond(ok_head() + SCHEMA)) as port:
        url = "http://" + host_fmt.replace("{P}", str(port)) + "/schema.json"
        H.case("t3-" + name, ["out", "-t", "json", url], env=env)
for name, h in [("localhost", "localhost:{P}"), ("localhost-dot", "localhost.:{P}"), ("localhost-upper", "LOCALHOST:{P}"),
                ("ipv4-short", "127.1:{P}"), ("ipv4-hex", "0x7f.0.0.1:{P}"), ("ipv4-octal", "0177.0.0.1:{P}"),
                ("ipv4-leading-zero", "127.000.000.001:{P}"), ("ipv4-int", "2130706433:{P}"),
                ("v4mapped", "[::ffff:127.0.0.1]:{P}"), ("v6-loopback", "[::1]:{P}"), ("v6-zone", "[fe80::1%25lo]:{P}"),
                ("v6-unspec", "[::]:{P}"), ("v4-unspec", "0.0.0.0:{P}"), ("empty-host", ":{P}"),
                ("sub-localhost", "w12.localhost:{P}"), ("underscore", "a_b.invalid:{P}"),
                ("long-label", "a" * 64 + ".invalid:{P}"), ("long-name", ".".join(["abcdefghij"] * 26) + ":{P}"),
                ("empty-label", "a..invalid:{P}"), ("trailing-dots", "localhost..:{P}"), ("port-zero-lead", "127.0.0.1:0{P}"),
                ("port-big", "127.0.0.1:99999"), ("port-name", "127.0.0.1:http"), ("pct-host", "local%68ost:{P}"),
                ("idna", "bücher.invalid:{P}"), ("runsc-hosts", "runsc:{P}"), ("vm-hosts", "VM:{P}"),
                ("userinfo", "u:p@127.0.0.1:{P}"), ("dns-nx", "w12-nonexistent.invalid:{P}")]:
    host_case("host-" + name, h)
host_case("host-localdomain", "localhost:{P}", env={"LOCALDOMAIN": "example.com", "RES_OPTIONS": "ndots:3 attempts:1"})
# HOSTALIASES sends the cgo reference build to glibc ("lookup w12alias: no such host"); the
# released netgo build and the port ask DNS (ADR-021): checked with a netgo lookup probe.
def netgo(x):
    return (x[0], x[1].replace(b"lookup w12alias: no such host", b"lookup w12alias on 203.0.113.53:53: no such host"), x[2], x[3])
with raw_server(respond(b"")) as port:
    H.case("t3-host-hostaliases", ["out", "-t", "json", f"http://w12alias:{port}/schema.json"],
           env={"HOSTALIASES": "/dev/null"}, norm=netgo)
# --- drivers over gonet ----------------------------------------------------------------
for name, dsn in [
    ("pg-localhost-dot", "pg://postgres:pgpass@localhost.:55413/testdb?sslmode=disable"),
    ("pg-v4mapped", "pg://postgres:pgpass@[::ffff:127.0.0.1]:55413/testdb?sslmode=disable"),
    ("pg-hostlist", "postgres://postgres:pgpass@127.0.0.1:1,localhost:55413/testdb?sslmode=disable"),
    ("pg-hostaddr", "postgres://postgres:pgpass@w12.invalid:55413/testdb?sslmode=disable&hostaddr=127.0.0.1"),
    ("pg-timeout-blackhole", "postgres://postgres:pgpass@10.255.255.1:5432/testdb?sslmode=disable&connect_timeout=1"),
    ("pg-nxdomain", "postgres://postgres:pgpass@w12-nonexistent.invalid:5432/testdb?sslmode=disable"),
    ("my-localhost", "my://root:mypass@localhost:33308/testdb"),
    ("my-v6", "my://root:mypass@[::1]:33308/testdb"),
    ("my-timeout", "mysql://root:mypass@tcp(10.255.255.1:3306)/testdb?timeout=1s"),
    ("ms-localhost", "mssql://SA:MSSQLServer-Passw0rd@localhost:11433/testdb"),
    ("ch-localhost", "clickhouse://default@localhost:9000/testdb"),
    ("mongo-localhost-dot", "mongodb://mongoadmin:secret@localhost.:27017/test?authSource=admin"),
]:
    H.case("t3-drv-" + name, ["out", "-t", "json", dsn])
H.summary()
