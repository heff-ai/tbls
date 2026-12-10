#!/usr/bin/env python3
"""Adversarial front-door cases for MongoDB TLS / X.509 / replica sets (independent
verification, 2026-12-10): Go `./tbls` vs the Rust front door over the core command matrix on
the setup.sh servers, for DSNs run.py does not cover: missing/unreadable TLS files,
TLS against a plain server and plain against a TLS server, conflicting TLS options, X.509
with a mismatching user name, seed lists with dead members, read preferences with staleness,
and `diff` against a json:// schema.

usage: sh tests/frontdoor/setup.sh && python3 tests/frontdoor/adversarial.py [results.json]
       [-j N] [--only dsn,...]; sh tests/frontdoor/setup.sh stop
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as base  # noqa: E402
fc, fm = base.fc, base.fm
T = base.TLS
SST = '&serverSelectionTimeoutMS=1500'

DSNS = [
    'mongodb://mongoadmin:secret@localhost:27130/tblsm_tls?authSource=admin&tls=true&tlsCAFile=%s/nope.pem' % T,
    'mongodb://mongoadmin:secret@localhost:27130/tblsm_tls?authSource=admin&tls=true&tlsCAFile=%s' % T,
    'mongodb://localhost:27141/tblsm_rs?tls=true&tlsCAFile=%s/ca.pem%s' % (T, SST),
    'mongodb://mongoadmin:secret@localhost:27130/tblsm_tls?authSource=admin%s' % SST,
    'mongodb://mongoadmin:secret@localhost:27130/tblsm_tls?authSource=admin&tls=true&tlsInsecure=true&tlsAllowInvalidCertificates=true',
    'mongodb://mongoadmin:secret@localhost:27130/tblsm_tls?authSource=admin&tls=false&tlsCAFile=%s/ca.pem' % T,
    'mongodb://CN=someoneelse@localhost:27130/tblsm_tls?authMechanism=MONGODB-X509&tls=true&tlsCAFile=%s/ca.pem'
    '&tlsCertificateKeyFile=%s/client.pem' % (T, T),
    'mongodb://u:p@localhost:27130/tblsm_tls?authMechanism=MONGODB-X509&tls=true&tlsCAFile=%s/ca.pem'
    '&tlsCertificateKeyFile=%s/client.pem' % (T, T),
    'mongodb://localhost:27130/tblsm_tls?authMechanism=MONGODB-X509&tls=true&tlsCAFile=%s/ca.pem'
    '&tlsCertificateKeyFile=%s/ca.pem%s' % (T, T, SST),
    'mongodb://localhost:27199,localhost:27141/tblsm_rs?replicaSet=rs0%s' % SST,
    'mongodb://localhost:27142/tblsm_rs?replicaSet=rs0&readPreference=nearest&maxStalenessSeconds=90',
    'mongodb://localhost:27142/tblsm_rs?replicaSet=rs0&readPreference=primary&maxStalenessSeconds=90',
    'mongodb://localhost:27141/tblsm_rs?directConnection=true&replicaSet=rs0',
    'mongodb://localhost:27141,localhost:27142/tblsm_rs?directConnection=true',
    'mongodb://localhost:27141/nosuchdb?replicaSet=rs0',
]


def cases():
    out = []
    for i, d in enumerate(DSNS):
        steps, files = fm.matrix(d)
        steps = fc.core(steps)
        if i == 10:
            steps.append(('diff-json', ['diff', d, 'json://s.json']))
            files['s.json'] = '{"name":"x","tables":[]}'
        out.append(fc.Case(d, steps, files, {}, None, base.norm, 120))
    return out


if __name__ == '__main__':
    sys.exit(fc.run(cases(), sys.argv[1:]))
