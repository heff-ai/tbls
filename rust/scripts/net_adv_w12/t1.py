"""TLS server variants (openssl s_server) and certificate shapes through `out -t json
https://...` (datasource-http-rs on crates/gohttp). Run: W12_WORK=<scratch> python3 -I t1.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import H, PKI, setup, s_server

setup()
CA = PKI + "/ca.pem"
ENV = {"SSL_CERT_FILE": CA}
import re
CUR = re.compile(rb"current time \S+ is")

def norm(x):
    """The verification time (seconds) can differ between the two runs."""
    return (x[0], CUR.sub(b"current time T is", x[1]), CUR.sub(b"current time T is", x[2]), x[3])

def tls(name, cert, opts=(), host="localhost", env=ENV, path="/schema.json", args=None):
    """Weak certificates (RSA-1024, SHA-1) need OpenSSL's security level 0 to load."""
    try:
        srv = s_server(cert, opts)
        port = srv.__enter__()
    except RuntimeError:
        opts = ["-cipher", "DEFAULT:@SECLEVEL=0"] + list(opts)
        srv = s_server(cert, opts)
        try:
            port = srv.__enter__()
        except RuntimeError:
            print(f"t1-{name}: SKIPPED (this OpenSSL cannot serve it)")
            return
    try:
        url = f"https://{host}:{port}{path}"
        H.case("t1-" + name, args or ["out", "-t", "json", url], env=env, norm=norm)
    finally:
        srv.__exit__(None, None, None)

# Certificate shapes (default server settings).
for c in ["rsa2048", "rsa4096", "rsa1024", "rsa3072s512", "pss", "pss_sig", "p256", "p384",
          "p521", "ed25519", "ed448", "sha1sig", "sha384sig", "cnonly", "ekuclient", "ekunone",
          "ekuany", "ekumulti", "nokeyusage", "kuwrong", "upper", "trailingdot", "wild",
          "wildpartial", "iponly", "dnsip", "uri", "critunknown", "noncritunknown", "negserial",
          "zeroserial", "bigserial", "expired", "future", "far", "policies", "aia", "unicodecn",
          "selfsigned", "rsa2048_dup", "inter_leaf", "inter_pathlen0_leaf", "inter_notca_leaf",
          "inter_nobc_leaf", "inter_noku_leaf", "inter_nc_ok_leaf", "inter_nc_bad_leaf",
          "inter_nc_excl_leaf", "inter_eku_client_leaf", "inter_eku_server_leaf",
          "inter_policy_leaf", "inter_expired_leaf", "inter2_leaf", "inter_leaf_rev",
          "inter_leaf_withroot", "inter_leaf_nochain"]:
    tls("cert-" + c, c)
# Host names against the certificates.
tls("host-ip-rsa2048", "rsa2048", host="127.0.0.1")
tls("host-ip-iponly", "iponly", host="127.0.0.1")
tls("host-iponly-byname", "iponly")
tls("host-dnsip-byip", "dnsip", host="127.0.0.1")
tls("host-upper-url", "rsa2048", host="LocalHost")
tls("host-trailingdot-url", "rsa2048", host="localhost.")
tls("host-trailingdot-cert-url", "trailingdot", host="localhost.")
tls("host-wild-sub", "wild", host="w12.localhost")
tls("host-wildpartial-sub", "wildpartial", host="w12.localhost")
tls("host-sub-localhost-rsa", "rsa2048", host="a.b.localhost")
tls("host-ec-root-both", "ec_root_leaf", env={"SSL_CERT_FILE": PKI + "/both.pem"})
tls("host-ec-root-only-ca", "ec_root_leaf")
# Trust stores.
tls("roots-none", "rsa2048", env={})
tls("roots-missing-file", "rsa2048", env={"SSL_CERT_FILE": PKI + "/nope.pem"})
tls("roots-leaf-as-root", "selfsigned", env={"SSL_CERT_FILE": PKI + "/selfsigned.pem"})
tls("roots-inter-as-root", "inter_leaf_nochain", env={"SSL_CERT_FILE": PKI + "/inter.crt"})
tls("roots-dir", "rsa2048", env={"SSL_CERT_DIR": PKI})
tls("roots-dir-list", "rsa2048", env={"SSL_CERT_DIR": "/nonexistent:" + PKI})
tls("roots-dir-empty-file", "rsa2048", env={"SSL_CERT_DIR": PKI, "SSL_CERT_FILE": "/dev/null"})
tls("roots-file-is-dir", "rsa2048", env={"SSL_CERT_FILE": PKI})
# Protocol versions, suites, groups, signature algorithms.
for name, opts in [
    ("tls13", ["-tls1_3"]), ("tls12", ["-tls1_2"]), ("tls11", ["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"]),
    ("tls10", ["-tls1", "-cipher", "DEFAULT@SECLEVEL=0"]),
    ("cbc-ecdhe-rsa-sha", ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA"]),
    ("cbc-ecdhe-rsa-aes256-sha", ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-SHA"]),
    ("cbc-ecdhe-rsa-sha256", ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA256"]),
    ("cbc-ecdhe-rsa-sha384", ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-SHA384"]),
    ("rsa-kx-gcm", ["-tls1_2", "-cipher", "AES128-GCM-SHA256"]),
    ("rsa-kx-cbc", ["-tls1_2", "-cipher", "AES128-SHA"]),
    ("3des", ["-tls1_2", "-cipher", "DES-CBC3-SHA:@SECLEVEL=0"]),
    ("ecdhe-3des", ["-tls1_2", "-cipher", "ECDHE-RSA-DES-CBC3-SHA:@SECLEVEL=0"]),
    ("dhe-gcm", ["-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256"]),
    ("chacha12", ["-tls1_2", "-cipher", "ECDHE-RSA-CHACHA20-POLY1305"]),
    ("aes256gcm12", ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384"]),
    ("rc4", ["-tls1_2", "-cipher", "ECDHE-RSA-RC4-SHA:@SECLEVEL=0"]),
    ("tls13-aes256", ["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]),
    ("tls13-chacha", ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]),
    ("tls13-ccm", ["-tls1_3", "-ciphersuites", "TLS_AES_128_CCM_SHA256"]),
    ("grp-p256", ["-groups", "P-256"]), ("grp-p384", ["-groups", "P-384"]),
    ("grp-p521", ["-groups", "P-521"]), ("grp-x448", ["-groups", "X448"]),
    ("grp-ffdhe", ["-groups", "ffdhe2048"]), ("grp-mlkem", ["-groups", "X25519MLKEM768"]),
    ("grp-p256mlkem", ["-groups", "SecP256r1MLKEM768"]), ("grp-p384mlkem", ["-groups", "SecP384r1MLKEM1024"]),
    ("grp-mlkem-only", ["-groups", "MLKEM768"]),
    ("grp-p521-tls12", ["-tls1_2", "-groups", "P-521"]),
    ("grp-x448-tls12", ["-tls1_2", "-groups", "X448:P-384"]),
    ("sig-pss13", ["-tls1_3", "-sigalgs", "rsa_pss_rsae_sha512"]),
    ("sig-pkcs1-13", ["-tls1_3", "-sigalgs", "rsa_pkcs1_sha256"]),
    ("sig-pkcs1-sha512-12", ["-tls1_2", "-sigalgs", "rsa_pkcs1_sha512"]),
    ("sig-pkcs1-sha1-12", ["-tls1_2", "-sigalgs", "RSA+SHA1:@SECLEVEL=0", "-cipher", "DEFAULT@SECLEVEL=0"]),
    ("sig-pss-12", ["-tls1_2", "-sigalgs", "rsa_pss_rsae_sha384"]),
    ("no-ticket", ["-no_ticket"]), ("small-frag", ["-max_send_frag", "512"]),
    ("verify-optional", ["-verify", "1", "-CAfile", CA]),
    ("verify-required", ["-Verify", "1", "-CAfile", CA]),
    ("verify-required12", ["-tls1_2", "-Verify", "1", "-CAfile", CA]),
    ("alpn-h2", ["-alpn", "h2"]), ("alpn-http11", ["-alpn", "http/1.1"]),
    ("alpn-other", ["-alpn", "spdy/3"]),
    ("no-ems", ["-tls1_2", "-no_ems"]), ("no-etm", ["-tls1_2", "-no_etm", "-cipher", "ECDHE-RSA-AES128-SHA"]),
    ("legacy-reneg", ["-tls1_2", "-legacy_renegotiation"]),
    ("serverpref-cbc", ["-tls1_2", "-serverpref", "-cipher", "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256"]),
    ("anti-replay-off", ["-tls1_3", "-no_anti_replay"]),
    ("prioritize-chacha", ["-prioritize_chacha"]),
]:
    tls("proto-" + name, "rsa2048", opts)
# EC leaves with suite restrictions.
for name, cert, opts in [
    ("ecdsa-cbc", "p256", ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-SHA"]),
    ("ecdsa-cbc-p384", "p384", ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-SHA"]),
    ("ecdsa-p521-12", "p521", ["-tls1_2"]),
    ("ecdsa-p521-cbc", "p521", ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-SHA"]),
    ("ed25519-12", "ed25519", ["-tls1_2"]),
    ("ed25519-cbc", "ed25519", ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-SHA"]),
    ("ecdsa-sha1-12", "p256", ["-tls1_2", "-sigalgs", "ECDSA+SHA1:@SECLEVEL=0", "-cipher", "DEFAULT@SECLEVEL=0"]),
    ("ecdsa-sha512-12", "p256", ["-tls1_2", "-sigalgs", "ecdsa_secp521r1_sha512"]),
    ("ecdsa-sha384-13-p256", "p256", ["-tls1_3", "-sigalgs", "ecdsa_secp384r1_sha384"]),
    ("pss-key-12", "pss", ["-tls1_2"]),
    ("pss-key-13", "pss", ["-tls1_3"]),
    ("rsa1024-cbc", "rsa1024", ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA"]),
    ("expired-cbc", "expired", ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA"]),
    ("wronghost-cbc", "iponly", ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA"]),
]:
    tls("ec-" + name, cert, opts)
# Through doc (several requests? no: one schema fetch) and with -c config dsn headers.
H.summary()
