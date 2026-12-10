#!/usr/bin/env python3
"""Creates the Spanner emulator databases the fixtures were recorded from.

usage: setup.py <emulator REST base, e.g. http://localhost:9020>

Instance projects/test-project/instances/test-instance with databases main, pgdb
(PostgreSQL dialect), empty, types (+ a proto bundle), rel and big. Statements are applied
one at a time; the emulator image used was gcr.io/cloud-spanner-emulator/emulator:latest
(2026-12-10).
"""
import base64, json, os, sys, urllib.request

BASE = sys.argv[1].rstrip("/") + "/v1/projects/test-project"
HERE = os.path.dirname(os.path.abspath(__file__))


def req(method, url, body=None):
    r = urllib.request.Request(BASE + url, method=method,
                               data=json.dumps(body).encode() if body is not None else None,
                               headers={"content-type": "application/json"})
    try:
        return 200, urllib.request.urlopen(r).read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def stmts(name):
    return [s.strip() for s in open(os.path.join(HERE, "ddl", name)).read().split(";\n") if s.strip()]


def mkdb(db, ddl, dialect=None, proto=None):
    body = {"createStatement": ('CREATE DATABASE "%s"' if dialect else "CREATE DATABASE `%s`") % db}
    if dialect:
        body["databaseDialect"] = dialect
    c, r = req("POST", "/instances/test-instance/databases", body)
    assert c == 200, r
    for s in ddl:
        b = {"statements": [s]}
        if proto is not None and s.startswith("CREATE PROTO BUNDLE"):
            b["protoDescriptors"] = proto
        c, r = req("PATCH", f"/instances/test-instance/databases/{db}/ddl", b)
        assert c == 200, (s, r)


def proto_descriptors():
    def v(n):
        o = b""
        while n >= 0x80:
            o += bytes([(n & 0x7f) | 0x80]); n >>= 7
        return o + bytes([n])
    f = lambda num, b: v(num << 3 | 2) + v(len(b)) + b
    i = lambda num, n: v(num << 3) + v(n)
    fld = f(1, b"title") + i(3, 1) + i(4, 1) + i(5, 9)
    book = f(1, b"Book") + f(2, fld)
    genre = f(1, b"Genre") + f(2, f(1, b"GENRE_UNSPECIFIED") + i(2, 0)) + f(2, f(1, b"FICTION") + i(2, 1))
    fdp = f(1, b"examples.proto") + f(2, b"examples") + f(4, book) + f(5, genre) + f(12, b"proto3")
    return base64.b64encode(f(1, fdp)).decode()


def big():
    out = []
    for t in range(300):
        name = "T%03d_" % t + "x" * 100
        cols = ",\n".join(f"  C{c:02d}_{'y' * 60} STRING(MAX)" for c in range(40))
        parent = "" if t % 10 == 0 else f",\n  INTERLEAVE IN PARENT T{(t // 10) * 10:03d}_{'x' * 100} ON DELETE CASCADE"
        pk = "Id INT64 NOT NULL,\n" if t % 10 == 0 else "Id INT64 NOT NULL,\n  Sub INT64 NOT NULL,\n"
        pkc = "(Id)" if t % 10 == 0 else "(Id, Sub)"
        out.append(f"CREATE TABLE {name} (\n  {pk}{cols}\n) PRIMARY KEY {pkc}{parent}")
        out.append(f"CREATE INDEX I{t:03d}_{'z' * 80} ON {name}(C00_{'y' * 60}, C01_{'y' * 60}) STORING (C02_{'y' * 60}, C03_{'y' * 60})")
    return out


c, r = req("POST", "/instances", {"instanceId": "test-instance", "instance": {
    "config": "projects/test-project/instanceConfigs/emulator-config", "displayName": "t", "nodeCount": 1}})
assert c == 200, r
mkdb("main", stmts("main.sql"))
mkdb("pgdb", stmts("pg.sql"), dialect="POSTGRESQL")
mkdb("empty", [])
mkdb("types", stmts("types.sql") + stmts("proto.sql"), proto=proto_descriptors())
mkdb("rel", stmts("rel.sql"))
mkdb("big", big())
print("ok")
