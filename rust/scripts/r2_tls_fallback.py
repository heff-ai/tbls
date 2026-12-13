#!/usr/bin/env python3
"""R2 (ADR-031 retry in the drivers): Go ./tbls vs the Rust front door against TLS 1.2 servers
with only ECDHE-RSA-AES128-SHA (PostgreSQL 15, MariaDB 10.5, MongoDB 4.4), and against the same
servers with default suites for certificate failures (never retried): stdout, stderr, exit
code, and the connections each server saw.

Setup (scratch directory R2_DIR, never under testdata/): build gohttp's
tests/probes/tlsfallback.go.txt as R2_DIR/tfprobe (Go 1.27.3) and run "tfprobe gencerts
R2_DIR/tfcerts" (the "wrong" CA); build crates/gcpauth/tests/fixtures/probe/r2probe.go.txt as
R2_DIR/r2probe and run "r2probe gencerts R2_DIR/r2certs" (chmod 644); then
  docker run -d --name r2-pg -e POSTGRES_PASSWORD=pgpass -e POSTGRES_DB=testdb -p 55499:5432 \
    -v R2_DIR/r2certs:/certs:ro postgres:15 bash -c 'cp /certs/server.pem /tmp/s.crt; \
    cp /certs/server.key /tmp/s.key; chown postgres /tmp/s.*; chmod 600 /tmp/s.key; \
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/s.crt \
    -c ssl_key_file=/tmp/s.key -c ssl_ciphers=ECDHE-RSA-AES128-SHA \
    -c ssl_min_protocol_version=TLSv1.2 -c ssl_max_protocol_version=TLSv1.2 -c log_connections=on'
  docker run -d --name r2-my -e MARIADB_ROOT_PASSWORD=mypass -e MARIADB_DATABASE=testdb \
    -p 33399:3306 -v R2_DIR/r2certs:/certs:ro mariadb:10.5 --ssl-ca=/certs/ca.pem \
    --ssl-cert=/certs/server.pem --ssl-key=/certs/server.key --tls-version=TLSv1.2 \
    --ssl-cipher=ECDHE-RSA-AES128-SHA
  docker run -d --name r2-mongo -p 27099:27017 -v R2_DIR/r2certs:/certs:ro mongo:4.4.18 \
    --tlsMode requireTLS --tlsCertificateKeyFile /certs/server.both.pem \
    --tlsCAFile /certs/ca.pem --tlsAllowConnectionsWithoutCertificates \
    --tlsDisabledProtocols TLS1_0,TLS1_1,TLS1_3 --setParameter opensslCipherConfig=ECDHE-RSA-AES128-SHA
and r2-pg2 (55498), r2-my2 (33398), r2-mongo2 (27098) the same without the cipher/version
options; create a table or two in each testdb. MySQL 8 refuses ECDHE-RSA-AES128-SHA (blocked
cipher), hence MariaDB. Run: R2_DIR=... python3 -I rust/scripts/r2_tls_fallback.py [pg|my|mongo|cert].
Spanner (gRPC, no retry: grpc-go offers no CBC suite) is rust/scripts/r2_spanner_tls.sh.
(2026-12-13: 25 identical, 0 different)."""
import json, os, re, subprocess, sys, tempfile

S = os.environ["R2_DIR"]
GO = "/home/user/tbls/tbls"
RS = "/home/user/tbls/rust/app/target/debug/tbls"
C = f"{S}/r2certs"
W = f"{S}/tfcerts"  # another CA (wrong root)

def pg_count():
    out = subprocess.run(["docker", "logs", "r2-pg"], capture_output=True, text=True)
    return (out.stdout + out.stderr).count("connection received")

def pg2_count():
    out = subprocess.run(["docker", "logs", "r2-pg2"], capture_output=True, text=True)
    return (out.stdout + out.stderr).count("connection received")

def my2_count():
    out = subprocess.run(["docker", "exec", "r2-my2", "mysql", "-N", "-uroot", "-pmypass", "-e",
                          "show global status like 'Connections'"], capture_output=True, text=True)
    return int(out.stdout.split()[-1]) - 1

def mongo2_count():
    out = subprocess.run(["docker", "logs", "r2-mongo2"], capture_output=True, text=True)
    return (out.stdout + out.stderr).count('"Connection accepted"')

def my_count():
    out = subprocess.run(["docker", "exec", "r2-my", "mysql", "-N", "-uroot", "-pmypass", "-e",
                          "show global status like 'Connections'"], capture_output=True, text=True)
    return int(out.stdout.split()[-1]) - 1  # the query's own connection

def mongo_count():
    out = subprocess.run(["docker", "logs", "r2-mongo"], capture_output=True, text=True)
    return (out.stdout + out.stderr).count('"Connection accepted"')

CASES = [
    # Default cipher suites (rustls negotiates): certificate failures are never retried.
    ("cert", pg2_count, f"postgres://postgres:pgpass@localhost:55498/testdb?sslmode=verify-full&sslrootcert={W}/ca.pem", {}),
    ("cert", pg2_count, f"postgres://postgres:pgpass@127.0.0.2:55498/testdb?sslmode=verify-full&sslrootcert={C}/ca.pem", {}),
    ("cert", pg2_count, f"postgres://postgres:pgpass@localhost:55498/testdb?sslmode=verify-full&sslrootcert={C}/ca.pem", {}),
    ("cert", my2_count, "mysql://root:mypass@localhost:33398/testdb?tls=true", {"SSL_CERT_FILE": f"{W}/ca.pem"}),
    ("cert", my2_count, "mysql://root:mypass@127.0.0.2:33398/testdb?tls=true", {"SSL_CERT_FILE": f"{C}/ca.pem"}),
    ("cert", my2_count, "mysql://root:mypass@localhost:33398/testdb?tls=true", {"SSL_CERT_FILE": f"{C}/ca.pem"}),
    ("cert", mongo2_count, f"mongodb://localhost:27098/testdb?tls=true&tlsCAFile={W}/ca.pem&serverSelectionTimeoutMS=2000&heartbeatFrequencyMS=60000", {}),
    ("cert", mongo2_count, f"mongodb://127.0.0.2:27098/testdb?tls=true&tlsCAFile={C}/ca.pem&serverSelectionTimeoutMS=2000&heartbeatFrequencyMS=60000", {}),
    ("cert", mongo2_count, f"mongodb://localhost:27098/testdb?tls=true&tlsCAFile={C}/ca.pem", {}),
    ("pg", pg_count, "postgres://postgres:pgpass@127.0.0.1:55499/testdb?sslmode=require", {}),
    ("pg", pg_count, f"postgres://postgres:pgpass@localhost:55499/testdb?sslmode=verify-full&sslrootcert={C}/ca.pem", {}),
    ("pg", pg_count, f"postgres://postgres:pgpass@127.0.0.1:55499/testdb?sslmode=verify-ca&sslrootcert={C}/ca.pem", {}),
    ("pg", pg_count, f"postgres://postgres:pgpass@localhost:55499/testdb?sslmode=verify-full&sslrootcert={W}/ca.pem", {}),
    ("pg", pg_count, f"postgres://postgres:pgpass@127.0.0.2:55499/testdb?sslmode=verify-full&sslrootcert={C}/ca.pem", {}),
    ("pg", pg_count, "postgres://postgres:pgpass@127.0.0.1:55499/testdb?sslmode=prefer", {}),
    ("pg", pg_count, "postgres://postgres:pgpass@127.0.0.1:55499/testdb?sslmode=require&sslnegotiation=direct", {}),
    ("my", my_count, "mysql://root:mypass@127.0.0.1:33399/testdb?tls=skip-verify", {}),
    ("my", my_count, "mysql://root:mypass@localhost:33399/testdb?tls=true", {"SSL_CERT_FILE": f"{C}/ca.pem"}),
    ("my", my_count, "mysql://root:mypass@127.0.0.1:33399/testdb?tls=preferred", {}),
    ("my", my_count, "mysql://root:mypass@localhost:33399/testdb?tls=true", {"SSL_CERT_FILE": f"{W}/ca.pem"}),
    ("my", my_count, "mysql://root:mypass@127.0.0.2:33399/testdb?tls=true", {"SSL_CERT_FILE": f"{C}/ca.pem"}),
    ("my", my_count, "mysql://root:wrong@127.0.0.1:33399/testdb?tls=skip-verify", {}),
    ("mongo", mongo_count, "mongodb://127.0.0.1:27099/testdb?tls=true&tlsInsecure=true", {}),
    ("mongo", mongo_count, f"mongodb://localhost:27099/testdb?tls=true&tlsCAFile={C}/ca.pem", {}),
    ("mongo", mongo_count, f"mongodb://localhost:27099/testdb?tls=true&tlsCAFile={W}/ca.pem&serverSelectionTimeoutMS=3000", {}),
]

def run(binary, dsn, env, cwd):
    e = {k: v for k, v in os.environ.items() if not k.startswith("RUST_ANYTHING")}
    e.update(env)
    p = subprocess.run([binary, "out", dsn, "-t", "json"], capture_output=True, cwd=cwd, env=e, timeout=120)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

def norm(s):
    return re.sub(r"\d+\.\d+\.\d+\.\d+:\d+->\d+\.\d+\.\d+\.\d+:\d+", "ADDR", s)

def main():
    only = sys.argv[1] if len(sys.argv) > 1 else None
    same = diff = 0
    rows = []
    with tempfile.TemporaryDirectory() as cwd:
        for kind, count, dsn, env in CASES:
            if only and kind != only:
                continue
            n0 = count(); g = run(GO, dsn, env, cwd); n1 = count()
            r = run(RS, dsn, env, cwd); n2 = count()
            ok = (g[0], norm(g[1]), norm(g[2])) == (r[0], norm(r[1]), norm(r[2]))
            same += ok; diff += not ok
            rows.append({"dsn": dsn, "env": env, "same": ok, "exit": [g[0], r[0]],
                         "conns": [n1 - n0, n2 - n1],
                         "go": (g[2].strip() or ("tables=%d" % len(json.loads(g[1])["tables"]) if g[0] == 0 else ""))[:300],
                         "rs": (r[2].strip() or ("tables=%d" % len(json.loads(r[1])["tables"]) if r[0] == 0 else ""))[:300]})
    for row in rows:
        print(json.dumps(row))
    print(f"identical {same}, different {diff}")

main()
