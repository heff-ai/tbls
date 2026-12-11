#!/usr/bin/env python3
"""Front-door proof of the scripted-server features (wave 8): Go `./tbls` vs the Rust front door
(`rust/app/target/debug/tbls`) against the scripted servers of tests/support/mock.rs
(`target/debug/examples/mockmongo <scenario>`, started fresh in the command's working
directory for every step, so Unix socket names resolve there), over a command subset of
rust/scripts/frontdoor_matrix.py: stdout, stderr, exit code, written files and every request
the servers saw (CSOT maxTimeMS values and concurrent OCSP requests normalized as in
tests/mock.rs). ADR-019: `os.architecture`, `platform` and `env` are removed from the handshake
`client` documents of Go's runs only (the port does not send them); see tests/mock.rs.

Covers wire compression, OCSP (stapled and responder answers), encrypted client keys,
retryable reads, loadBalanced=true, timeoutMS, Unix domain sockets and TLS to IPv6 literals.

usage: cargo build --examples && [TBLS_FRONT_DOOR=<copy>] python3 tests/frontdoor/mock_e2e.py [results.json]
       (sequential: the scripted servers use fixed ports)
"""
import os, re, signal, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
sys.path.insert(0, os.path.join(CRATE, '../scripts'))
import frontdoor_cloud as fc  # noqa: E402
import frontdoor_matrix as fm  # noqa: E402

MOCK = os.path.join(CRATE, 'target/debug/examples/mockmongo')
# A copy of the front door may be named (other builds replace rust/app/target/debug/tbls).
fm.RUST = os.environ.get('TBLS_FRONT_DOOR', fm.RUST)
TLS = os.path.join(CRATE, 'tests/fixtures/tls')
RTT = re.compile(r'Average RTT: \d+')
MAXTIME = re.compile(r'maxTimeMS: NumberLong\(\d+\)')
OK_STEPS = ('out-json', 'out-md', 'out-dot', 'doc', 'lint-dsn', 'ls')
ERR_STEPS = ('out-json', 'ls')

CASES = [
    # (scenario, DSN, succeeds)
    ('compress', 'mongodb://localhost:37141/mockdb?compressors=zlib', True),
    ('compress', 'mongodb://localhost:37141/mockdb?compressors=snappy', True),
    ('compress', 'mongodb://localhost:37143/mockdb?compressors=snappy,zstd', True),
    ('ocsp', 'mongodb://localhost:37151/mockdb?tls=true&tlsCAFile={T}/ocsp/ca.pem', True),
    ('ocsp', 'mongodb://localhost:37152/mockdb?tls=true&tlsCAFile={T}/ocsp/ca.pem&serverSelectionTimeoutMS=700', False),
    ('ocsp', 'mongodb://localhost:37159/mockdb?tls=true&tlsCAFile={T}/ocsp/ca.pem', True),
    ('ocsp', 'mongodb://localhost:37161/mockdb?tls=true&tlsCAFile={T}/ocsp/ca.pem&serverSelectionTimeoutMS=700', False),
    ('ocsp', 'mongodb://localhost:37164/mockdb?tls=true&tlsCAFile={T}/ocsp/ca.pem', True),
    ('tls', 'mongodb://localhost:37131/mockdb?tls=true&tlsCAFile={T}/ca.pem&tlsCertificateKeyFile={T}/client-enc.pem&tlsCertificateKeyFilePassword=secret', True),
    ('tls', 'mongodb://localhost:37131/mockdb?tls=true&tlsCAFile={T}/ca.pem&tlsCertificateKeyFile={T}/client-enc.pem&tlsCertificateKeyFilePassword=wrong', False),
    ('tls', 'mongodb://[::ffff:127.0.0.1]:37131/mockdb?tls=true&tlsCAFile={T}/ca.pem', True),
    ('tls', 'mongodb://[::ffff:127.0.0.1]:37133/mockdb?tls=true&tlsCAFile={T}/ca.pem&serverSelectionTimeoutMS=700', False),
    ('retry', 'mongodb://localhost:37171/mockdb', True),
    ('retry', 'mongodb://localhost:37172/mockdb', False),
    ('retry', 'mongodb://localhost:37173/mockdb', True),
    ('retry', 'mongodb://localhost:37176/mockdb', True),
    ('retry', 'mongodb://localhost:37179/mockdb', False),
    ('retry', 'mongodb://localhost:37171/mockdb?retryReads=false', False),
    ('lb', 'mongodb://localhost:37185/mockdb?loadBalanced=true', True),
    ('lb', 'mongodb://localhost:37186/mockdb?loadBalanced=true', False),
    ('lb', 'mongodb://localhost:37188/mockdb?loadBalanced=true', True),
    ('lb', 'mongodb://ldapuser:ldappass@localhost:37189/mockdb?loadBalanced=true&authMechanism=PLAIN', True),
    ('lb', 'mongodb://localhost:37183/mockdb?loadBalanced=true&compressors=zstd', True),
    ('compress', 'mongodb://localhost:37141/mockdb?timeoutMS=10000', True),
    ('retry', 'mongodb://localhost:37179/mockdb?timeoutMS=10000', True),
    ('standalones', 'mongodb://localhost:37100/mockdb?timeoutMS=400', False),
    ('unix', 'mongodb://mongomock.sock/mockdb', True),
    ('unix', 'mongodb://mongomock-tls.sock/mockdb?tls=true&tlsInsecure=true', True),
    ('unix', 'mongodb://ldapuser:ldappass@mongomocksock/mockdb?authMechanism=PLAIN', True),
    ('unix', 'mongodb://mongomock-tls.sock/mockdb?tls=true&tlsCAFile={T}/ca.pem&serverSelectionTimeoutMS=700', False),
    ('unix', 'mongodb://missing.sock/mockdb?serverSelectionTimeoutMS=500', False),
]


def sort_ocsp(lines):
    out, run = [], []
    for l in lines:
        if l.startswith('OCSP POST '):
            run.append(l)
            continue
        out += sorted(run) + [l]
        run = []
    return out + sorted(run)


def norm(s):
    return RTT.sub('Average RTT: <rtt>', s)


def _balanced_end(s, i):
    depth, in_str = 0, False
    while i < len(s):
        c = s[i]
        if in_str:
            if c == '\\':
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(s)


def _remove_member(doc, key):
    i = doc.find(', %s: ' % key)
    if i < 0:
        return doc
    v = i + len(key) + 4
    if doc[v] == '{':
        end = _balanced_end(doc, v)
    else:
        j = v + 1
        while j < len(doc) and doc[j] != '"':
            j += 2 if doc[j] == '\\' else 1
        end = j + 1
    return doc[:i] + doc[end:]


def adr019_go_log(text):
    """The handshake fields ADR-019 drops, removed from every `client: {...}` document."""
    out, rest = [], text
    while True:
        i = rest.find('client: {')
        if i < 0:
            return ''.join(out) + rest
        start = i + len('client: ')
        end = _balanced_end(rest, start)
        doc = rest[start:end]
        for k in ('architecture', 'platform', 'env'):
            doc = _remove_member(doc, k)
        out.append(rest[:start] + doc)
        rest = rest[end:]


def hook_for(scenario):
    def hook(step, env):
        cwd = os.path.join(os.path.dirname(env['HOME']), 'cwd')
        log = os.path.join(os.path.dirname(env['HOME']), 'mock-%s.log' % step)
        p = subprocess.Popen([MOCK, scenario, log], cwd=cwd)
        for _ in range(100):
            if os.path.exists(log):
                break
            time.sleep(0.05)
        time.sleep(0.2)

        go_side = 'RUST_ANYTHING_FALLBACK_LOG' not in env

        def done():
            time.sleep(0.3)
            p.send_signal(signal.SIGTERM)
            p.wait()
            for f in os.listdir(cwd):  # the Unix sockets of the scenario
                if f.endswith('sock'):
                    os.remove(os.path.join(cwd, f))
            text = open(log).read() if os.path.exists(log) else ''
            if go_side:
                text = adr019_go_log(text)
            return sort_ocsp(MAXTIME.sub('maxTimeMS: NumberLong(<n>)', text).splitlines())
        return done
    return hook


def cases():
    out = []
    for scenario, dsn, ok in CASES:
        dsn = dsn.replace('{T}', TLS)
        steps, files = fm.matrix(dsn, images=False)
        keep = OK_STEPS if ok else ERR_STEPS
        steps = [s for s in steps if s[0] in keep]
        out.append(fc.Case('%s %s' % (scenario, dsn.replace(TLS, '{T}')), steps, files, {},
                           hook_for(scenario), norm, 120))
    return out


if __name__ == '__main__':
    argv = sys.argv[1:]
    if '-j' not in argv:
        argv += ['-j', '1']
    sys.exit(fc.run(cases(), argv))
