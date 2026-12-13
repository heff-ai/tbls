"""Scratch PKI for the W12 net/TLS sweep (openssl CLI). make(dir) writes ca.pem and the
leaf/intermediate variants listed in LEAVES as <name>.pem (certificate chain as served)
and <name>.key. Nothing is written outside `dir`."""
import os, subprocess

def sh(args, cwd, inp=None):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True, input=inp)

def key(cwd, name, kind):
    if kind.startswith("rsa"):
        bits = kind[3:] or "2048"
        sh(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", name], cwd)
    elif kind == "pss":
        sh(["openssl", "genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048", "-out", name], cwd)
    elif kind in ("P-256", "P-384", "P-521"):
        sh(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{kind}", "-out", name], cwd)
    elif kind in ("ed25519", "ed448"):
        sh(["openssl", "genpkey", "-algorithm", kind.upper(), "-out", name], cwd)
    else:
        raise ValueError(kind)

def cert(cwd, name, kind, issuer, exts, subj="/CN=w12 leaf", days="30", md="sha256",
         start=None, sigopt=None, serial=None):
    """issuer None: self-signed. exts: openssl v3 extension lines."""
    key(cwd, name + ".key", kind)
    with open(os.path.join(cwd, name + ".ext"), "w") as f:
        f.write("[x]\n" + "\n".join(exts) + "\n")
    sh(["openssl", "req", "-new", "-key", name + ".key", "-subj", subj, "-out", name + ".csr"], cwd)
    a = ["openssl", "x509", "-req", "-in", name + ".csr", "-out", name + ".crt", "-extfile",
         name + ".ext", "-extensions", "x"]
    if md:
        a += ["-" + md]
    if sigopt:
        for s in sigopt:
            a += ["-sigopt", s]
    if serial is not None:
        a += ["-set_serial", str(serial)]
    a += ["-days", days]
    if issuer:
        a += ["-CA", issuer + ".crt", "-CAkey", issuer + ".key"]
        if serial is None:
            a += ["-CAcreateserial"]
    else:
        a += ["-key", name + ".key"]
    sh(a, cwd)
    if start:
        redate(cwd, name, issuer, start)

def redate(cwd, name, issuer, start):
    """Re-sign <name>.crt with other validity dates (python cryptography; openssl x509 cannot
    set notBefore)."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    p = lambda n: os.path.join(cwd, n)
    c = x509.load_pem_x509_certificate(open(p(name + ".crt"), "rb").read())
    ik = serialization.load_pem_private_key(open(p((issuer or name) + ".key"), "rb").read(), None)
    f = lambda t: datetime.datetime.strptime(t, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(c.subject).issuer_name(c.issuer)
         .public_key(c.public_key()).serial_number(c.serial_number)
         .not_valid_before(f(start[0])).not_valid_after(f(start[1])))
    for e in c.extensions:
        b = b.add_extension(e.value, e.critical)
    open(p(name + ".crt"), "wb").write(b.sign(ik, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))

CA = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign",
      "subjectKeyIdentifier=hash"]
SAN = "subjectAltName=DNS:localhost,IP:127.0.0.1"
LEAF = ["basicConstraints=CA:FALSE", "keyUsage=critical,digitalSignature,keyEncipherment",
        "extendedKeyUsage=serverAuth", SAN]
LEAF_EC = ["basicConstraints=CA:FALSE", "keyUsage=critical,digitalSignature",
           "extendedKeyUsage=serverAuth", SAN]

def chain(cwd, name, parts):
    """<name>.pem: the served chain; <name>.chain: the certificates after the leaf."""
    for suffix, ps in ((".pem", parts), (".chain", parts[1:])):
        with open(os.path.join(cwd, name + suffix), "wb") as out:
            for p in ps:
                with open(os.path.join(cwd, p + ".crt"), "rb") as f:
                    out.write(f.read())

def make(d):
    os.makedirs(d, exist_ok=True)
    cert(d, "ca", "rsa2048", None, CA, subj="/CN=w12 root")
    cert(d, "ca2", "P-384", None, CA, subj="/CN=w12 root 2")
    simple = {
        "rsa2048": ("rsa2048", LEAF, {}),
        "rsa4096": ("rsa4096", LEAF, {}),
        "rsa1024": ("rsa1024", LEAF, {}),
        "rsa3072s512": ("rsa3072", LEAF, {"md": "sha512"}),
        "pss": ("pss", LEAF, {}),
        "pss_sig": ("rsa2048", LEAF, {"sigopt": ["rsa_padding_mode:pss", "rsa_pss_saltlen:-1"]}),
        "p256": ("P-256", LEAF_EC, {}),
        "p384": ("P-384", LEAF_EC, {}),
        "p521": ("P-521", LEAF_EC, {}),
        "ed25519": ("ed25519", LEAF_EC, {"md": None}),
        "ed448": ("ed448", LEAF_EC, {"md": None}),
        "sha1sig": ("rsa2048", LEAF, {"md": "sha1"}),
        "sha384sig": ("rsa2048", LEAF, {"md": "sha384"}),
        "cnonly": ("rsa2048", LEAF[:3], {"subj": "/CN=localhost"}),
        "ekuclient": ("rsa2048", LEAF[:2] + ["extendedKeyUsage=clientAuth", SAN], {}),
        "ekunone": ("rsa2048", LEAF[:2] + [SAN], {}),
        "ekuany": ("rsa2048", LEAF[:2] + ["extendedKeyUsage=anyExtendedKeyUsage", SAN], {}),
        "ekumulti": ("rsa2048", LEAF[:2] + ["extendedKeyUsage=clientAuth,serverAuth,codeSigning", SAN], {}),
        "nokeyusage": ("rsa2048", ["basicConstraints=CA:FALSE", "extendedKeyUsage=serverAuth", SAN], {}),
        "kuwrong": ("rsa2048", ["basicConstraints=CA:FALSE", "keyUsage=critical,cRLSign", "extendedKeyUsage=serverAuth", SAN], {}),
        "ipv6san": ("rsa2048", LEAF[:3] + ["subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1"], {}),
        "upper": ("rsa2048", LEAF[:3] + ["subjectAltName=DNS:LOCALHOST,IP:127.0.0.1"], {}),
        "trailingdot": ("rsa2048", LEAF[:3] + ["subjectAltName=DNS:localhost."], {}),
        "wild": ("rsa2048", LEAF[:3] + ["subjectAltName=DNS:*.localhost"], {}),
        "wildpartial": ("rsa2048", LEAF[:3] + ["subjectAltName=DNS:w*.localhost"], {}),
        "iponly": ("rsa2048", LEAF[:3] + ["subjectAltName=IP:127.0.0.1"], {}),
        "dnsip": ("rsa2048", LEAF[:3] + ["subjectAltName=DNS:127.0.0.1"], {}),
        "uri": ("rsa2048", LEAF[:3] + ["subjectAltName=DNS:localhost,URI:https://localhost/x,email:a@b.c"], {}),
        "critunknown": ("rsa2048", LEAF + ["1.2.3.4.5=critical,ASN1:NULL"], {}),
        "noncritunknown": ("rsa2048", LEAF + ["1.2.3.4.5=ASN1:UTF8String:hello"], {}),
        "negserial": ("rsa2048", LEAF, {"serial": -5}),
        "zeroserial": ("rsa2048", LEAF, {"serial": 0}),
        "bigserial": ("rsa2048", LEAF, {"serial": 2**170}),
        "expired": ("rsa2048", LEAF, {"start": ("20200101000000Z", "20200201000000Z")}),
        "future": ("rsa2048", LEAF, {"start": ("20400101000000Z", "20410101000000Z")}),
        "far": ("rsa2048", LEAF, {"start": ("20200101000000Z", "20991231235959Z")}),
        "policies": ("rsa2048", LEAF + ["certificatePolicies=1.2.3.4,2.23.140.1.2.1"], {}),
        "aia": ("rsa2048", LEAF + ["authorityInfoAccess=OCSP;URI:http://127.0.0.1:9/ocsp,caIssuers;URI:http://127.0.0.1:9/ca.crt"], {}),
        "unicodecn": ("rsa2048", LEAF, {"subj": "/CN=w12 leaf é中/O=École"}),
    }
    for name, (kind, exts, kw) in simple.items():
        cert(d, name, kind, "ca", exts, **kw)
        chain(d, name, [name])
    # Leaves under the P-384 root.
    cert(d, "ec_root_leaf", "P-256", "ca2", LEAF_EC)
    chain(d, "ec_root_leaf", ["ec_root_leaf"])
    # Intermediates.
    inter = {
        "inter": CA,
        "inter_pathlen0": ["basicConstraints=critical,CA:TRUE,pathlen:0", "keyUsage=critical,keyCertSign"],
        "inter_notca": ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,keyCertSign"],
        "inter_nobc": ["keyUsage=critical,keyCertSign"],
        "inter_noku": ["basicConstraints=critical,CA:TRUE"],
        "inter_nc_ok": CA + ["nameConstraints=critical,permitted;DNS:localhost,permitted;IP:127.0.0.0/255.0.0.0"],
        "inter_nc_bad": CA + ["nameConstraints=critical,permitted;DNS:example.com"],
        "inter_nc_excl": CA + ["nameConstraints=critical,excluded;IP:127.0.0.0/255.0.0.0"],
        "inter_eku_client": CA + ["extendedKeyUsage=clientAuth"],
        "inter_eku_server": CA + ["extendedKeyUsage=serverAuth"],
        "inter_policy": CA + ["certificatePolicies=1.2.3.4", "policyConstraints=requireExplicitPolicy:0"],
        "inter_expired": (CA, {"start": ("20200101000000Z", "20200201000000Z")}),
    }
    for name, spec in inter.items():
        exts, kw = (spec if isinstance(spec, tuple) else (spec, {}))
        cert(d, name, "rsa2048", "ca", exts, subj=f"/CN=w12 {name}", **kw)
        cert(d, name + "_leaf", "rsa2048", name, LEAF)
        chain(d, name + "_leaf", [name + "_leaf", name])
    # Chain of two intermediates under a pathlen:0 intermediate (Go: too many intermediates).
    cert(d, "inter2", "rsa2048", "inter_pathlen0", CA, subj="/CN=w12 inter2")
    cert(d, "inter2_leaf", "rsa2048", "inter2", LEAF)
    chain(d, "inter2_leaf", ["inter2_leaf", "inter2", "inter_pathlen0"])
    # Served out of order, and with the root included, and without the intermediate.
    chain(d, "inter_leaf_rev", ["inter_leaf", "ca", "inter"])
    chain(d, "inter_leaf_withroot", ["inter_leaf", "inter", "ca"])
    chain(d, "inter_leaf_nochain", ["inter_leaf"])
    chain(d, "rsa2048_dup", ["rsa2048", "rsa2048"])
    for n in ("inter_leaf_rev", "inter_leaf_withroot", "inter_leaf_nochain", "rsa2048_dup"):
        base = n.split("_rev")[0].split("_withroot")[0].split("_nochain")[0].split("_dup")[0]
        with open(os.path.join(d, base + ".key"), "rb") as s, open(os.path.join(d, n + ".key"), "wb") as t:
            t.write(s.read())
    # Self-signed leaf.
    cert(d, "selfsigned", "rsa2048", None, LEAF, subj="/CN=localhost")
    chain(d, "selfsigned", ["selfsigned"])
    # Client certificate for servers that verify one.
    cert(d, "client", "rsa2048", "ca", ["basicConstraints=CA:FALSE", "extendedKeyUsage=clientAuth"], subj="/CN=client")
    with open(os.path.join(d, "ca.crt"), "rb") as f:
        ca = f.read()
    with open(os.path.join(d, "ca2.crt"), "rb") as f:
        ca2 = f.read()
    with open(os.path.join(d, "ca.pem"), "wb") as f:
        f.write(ca)
    with open(os.path.join(d, "both.pem"), "wb") as f:
        f.write(ca + ca2)

if __name__ == "__main__":
    import sys
    make(sys.argv[1])
