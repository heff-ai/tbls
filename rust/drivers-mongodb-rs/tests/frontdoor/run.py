#!/usr/bin/env python3
"""Front-door proof for MongoDB TLS / X.509 / replica sets: Go `./tbls` vs the Rust front door
(`rust/app/target/debug/tbls`) against real mongod 4.4.18 servers (setup.sh: a TLS-only
mongod with X.509 users, a three-member replica set), for the DSNs of
../fixtures/live/dsns.txt moved to this setup's ports (plus a few more), over the command
matrix of rust/scripts/frontdoor_matrix.py (via frontdoor_cloud.py): stdout, stderr, exit
code and written files. `Average RTT` values in server-selection errors are normalized.

usage: sh tests/frontdoor/setup.sh && python3 tests/frontdoor/run.py [results.json] [-j N]
       [--only dsn,dsn]; sh tests/frontdoor/setup.sh stop
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
sys.path.insert(0, os.path.join(CRATE, '../scripts'))
import frontdoor_cloud as fc  # noqa: E402
import frontdoor_matrix as fm  # noqa: E402

TLS = os.path.join(CRATE, 'tests/fixtures/tls')
# A copy of the front door may be named (other builds replace rust/app/target/debug/tbls).
fm.RUST = os.environ.get('TBLS_FRONT_DOOR', fm.RUST)
PORTS = {'27030': '27130', '27041': '27141', '27042': '27142', '27043': '27143'}
FULL = {0, 1, 2, 12, 'extra0'}
RTT = re.compile(r'Average RTT: \d+')


def norm(s):
    return RTT.sub('Average RTT: <rtt>', s)


def move(dsn):
    dsn = re.sub(r':(270[34][0-9])\b', lambda m: ':' + PORTS.get(m.group(1), m.group(1)), dsn)
    return dsn.replace('tests/fixtures/tls/', TLS + '/')


def cases():
    dsns = [move(l.strip()) for l in open(os.path.join(CRATE, 'tests/fixtures/live/dsns.txt')) if l.strip()]
    extra = [
        # several collections over X.509 (EC key; sampleSize = all documents: a smaller $sample is
        # random in Go too), secondary reads on the replica set by name
        'mongodb://localhost:27130/tblsm_tls?authMechanism=MONGODB-X509&tls=true&tlsCAFile=%s/ca.pem'
        '&tlsCertificateKeyFile=%s/clientec.pem&sampleSize=3' % (TLS, TLS),
        'mongodb://localhost:27141,localhost:27142/tblsm_rs?replicaSet=rs0&readPreference=secondary',
        'mongodb://mongoadmin:secret@localhost:27130/tblsm_tls?authSource=admin&tls=true&tlsCAFile=%s/ca.pem'
        '&multipleFieldType=true' % TLS,
        'mongodb://localhost:27130/tblsm_tls?tls=true&tlsCAFile=%s/ca.pem&serverSelectionTimeoutMS=1500'
        '&tlsCertificateKeyFile=%s/missing.pem' % (TLS, TLS),
    ]
    out = []
    for i, d in enumerate(dsns + extra):
        key = i if i < len(dsns) else 'extra%d' % (i - len(dsns))
        steps, files = fm.matrix(d)
        if key not in FULL:
            steps = fc.core(steps)
        out.append(fc.Case(d, steps, files, {}, None, norm, 120))
    return out


if __name__ == '__main__':
    sys.exit(fc.run(cases(), sys.argv[1:]))
