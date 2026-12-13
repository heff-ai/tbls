"""ML-DSA certificates (Go 1.27: TLS 1.3 server keys and certificate signatures) and the
ML-KEM / P-521 key exchanges against a Go 1.27.3 HTTPS server (gotls.go.txt), through
`out -t json https://...`. Run: W12_WORK=<scratch> python3 -I t2.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import H, PKI, setup, go_server, gotls_bin, go_h2proxy, s_server

setup()
gotls_bin()
open(os.path.join(PKI, "mlinter_chain.pem"), "wb").write(
    open(os.path.join(PKI, "mlinter_leaf.crt"), "rb").read() + open(os.path.join(PKI, "mlinter.crt"), "rb").read())

def g(name, cert, key, ca="ca.pem", extra=(), host="localhost", env=None):
    with go_server(cert, key, extra) as port:
        e = {"SSL_CERT_FILE": os.path.join(PKI, ca)}
        e.update(env or {})
        H.case("t2-" + name, ["out", "-t", "json", f"https://{host}:{port}/schema.json"], env=e)

for l in ("44", "65", "87"):
    g("mldsa" + l, f"mldsa{l}.crt", f"mldsa{l}.key")
    g("mldsa" + l + "-ip", f"mldsa{l}.crt", f"mldsa{l}.key", host="127.0.0.1")
g("mldsa65-tls12only", "mldsa65.crt", "mldsa65.key", extra=["12", "12"])
g("mldsa65-wrongroot", "mldsa65.crt", "mldsa65.key", ca="ca2.crt")
g("mlroot-leaf", "mlroot_leaf.crt", "mlroot_leaf.key", ca="mlroot.crt")
g("mlroot-leaf-tls12", "mlroot_leaf.crt", "mlroot_leaf.key", ca="mlroot.crt", extra=["12", "12"])
g("mlroot-leaf-untrusted", "mlroot_leaf.crt", "mlroot_leaf.key")
g("mlinter-chain", "mlinter_chain.pem", "mlinter_leaf.key")
g("mlinter-nochain", "mlinter_leaf.crt", "mlinter_leaf.key")
g("mlinter-as-root", "mlinter_leaf.crt", "mlinter_leaf.key", ca="mlinter.crt")
for name, curves in [("x25519mlkem", "4588"), ("p256mlkem", "4587"), ("p384mlkem", "4589"),
                     ("p521", "25"), ("p384", "24"), ("x25519", "29")]:
    g("kx-" + name, "rsa2048.pem", "rsa2048.key", extra=["0", "0", curves])
    g("kx12-" + name, "rsa2048.pem", "rsa2048.key", extra=["12", "12", curves])
g("tls13only-go", "rsa2048.pem", "rsa2048.key", extra=["13", "13"])
g("p521-leaf-go13", "p521.pem", "p521.key", extra=["13", "13"])
g("p521-leaf-go12", "p521.pem", "p521.key", extra=["12", "12"])
g("ed25519-leaf-go12", "ed25519.pem", "ed25519.key", extra=["12", "12"])
import re
RACE = re.compile(rb'(: )(malformed HTTP response "\\x00\\x00\$\\x04[^\n]*|unexpected EOF)\n')

def h2race(x):
    """Go and the port send CONNECT as HTTP/1.1 on an h2 proxy connection; whether the
    proxy's SETTINGS frame or its close is read first is a race in both."""
    return (x[0], RACE.sub(rb"\1<h2 preface or EOF>\n", x[1]), x[2], x[3])

# HTTPS proxy that negotiates h2 (decline-inventory http.rs:1819): absolute-form requests
# over h2 for http targets, CONNECT over h2 for https targets.
if not os.path.exists(os.path.join(PKI, "named.pem")):
    import pki
    pki.cert(PKI, "named", "rsa2048", "ca", pki.LEAF[:3] + ["subjectAltName=DNS:w12.example,DNS:localhost"])
    pki.chain(PKI, "named", ["named"])
with s_server("named") as tls_port:
    with go_h2proxy("rsa2048.pem", "rsa2048.key", tls_port) as pport:
        ca = {"SSL_CERT_FILE": os.path.join(PKI, "ca.pem")}
        for name, env, url in [
            ("h2proxy-http-target", {"HTTP_PROXY": f"https://localhost:{pport}"}, "http://w12.example:8080/s.json"),
            ("h2proxy-https-target", {"HTTPS_PROXY": f"https://localhost:{pport}"}, "https://w12.example:8443/schema.json"),
            ("h2proxy-https-target-wronghost", {"HTTPS_PROXY": f"https://localhost:{pport}"}, "https://w12.other:8443/schema.json"),
            ("h2proxy-by-ip", {"HTTPS_PROXY": f"https://127.0.0.1:{pport}"}, "https://w12.example:8443/schema.json"),
            ("h2proxy-untrusted", {"HTTPS_PROXY": f"https://localhost:{pport}", "SSL_CERT_FILE": os.path.join(PKI, "ca2.crt")},
             "https://w12.example:8443/schema.json"),
            ("h2proxy-auth", {"HTTP_PROXY": f"https://u:p@localhost:{pport}"}, "http://w12.example:8080/s.json"),
        ]:
            e = dict(ca)
            e.update(env)
            H.case("t2-" + name, ["out", "-t", "json", url], env=e, norm=h2race)
H.summary()
