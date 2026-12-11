#!/usr/bin/env python3
"""GOOGLE_SDK_GO_LOGGING_LEVEL proof: Go `./tbls` vs the front door through fakebq, for every
scenario in ../fixtures/cases, each at several logging levels; compares exit status, stdout
and stderr. stderr is normalized only where Go is not deterministic: each log line's
`timestamp` (checked against time.RFC3339's shape first), `Date` header values (the fake
server's clock), and the member order inside `"headers":{...}` (Go ranges over a map).

JWTs (service-account assertions, self-signed tokens) carry the run's clock: their claims are
compared without `iat`/`exp`, their signature not at all (the bytes are proved by the replay
tests).

ADR-019: the port does not send `X-Goog-Api-Client` (BigQuery's `gl-go/... gccl/...` and the
auth library's `google-byoid-sdk ...` usage metrics), so that one member is removed from the
`"headers"` objects of Go's log lines only; the port's lines are compared as they are.

usage: logcmp.py <fakebq> [--cases DIR] [--levels debug,info,...] [--only a,b] [-j N]
"""
import base64, json, os, re, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '../../../..'))
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')
TS = re.compile(rb'^\{"timestamp":"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d))"')
DATE = re.compile(rb'"Date":"[^"]*"')
FOREVER = {'token_500'}
JWT = re.compile(rb'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')


def b64(s):
    return base64.urlsafe_b64decode(s + b'=' * (-len(s) % 4))


def jwt_norm(m):
    h, c, _ = m.group(0).split(b'.')
    claims = json.loads(b64(c))
    for k in ('iat', 'exp'):
        if k in claims:
            claims[k] = 'T'
    return b'JWT(' + b64(h) + b'|' + json.dumps(claims, sort_keys=True).encode() + b')'


def scan_string(b, i):
    """b[i] == '"': index after the closing quote."""
    i += 1
    while b[i:i + 1] != b'"':
        i += 2 if b[i:i + 1] == b'\\' else 1
    return i + 1


ADR019_DROPPED = (b'"x-goog-api-client":',)


def sort_headers(line, drop=()):
    out, i = bytearray(), 0
    while True:
        j = line.find(b'"headers":{', i)
        if j < 0:
            out += line[i:]
            return bytes(out)
        k = j + len(b'"headers":{')
        out += line[i:k]
        members, start, depth = [], k, 0
        while True:
            c = line[k:k + 1]
            if c == b'"':
                k = scan_string(line, k)
                continue
            if c == b'{':
                depth += 1
            elif c == b'}' and depth == 0:
                members.append(line[start:k]); break
            elif c == b'}':
                depth -= 1
            elif c == b',' and depth == 0:
                members.append(line[start:k]); start = k + 1
            k += 1
        out += b','.join(sorted(m for m in members
                                if m and not m.lower().startswith(drop))) + b'}'
        i = k + 1


def norm(stderr, go=False):
    lines = []
    for l in stderr.split(b'\n'):
        m = TS.match(l)
        if m:
            l = b'{"timestamp":"TS"' + l[m.end():]
            l = DATE.sub(b'"Date":"D"', l)
            l = sort_headers(l, ADR019_DROPPED if go else ())
            l = JWT.sub(jwt_norm, l)
        elif l.startswith(b'{"timestamp"'):
            l = b'BAD TIMESTAMP ' + l
        lines.append(l)
    return b'\n'.join(lines)


def run(binary, c, level, fake):
    d = tempfile.mkdtemp(prefix='bqlog-')
    scen = os.path.join(d, 's.json'); json.dump(c['scenario'], open(scen, 'w'))
    rec, addr, ca = (os.path.join(d, n) for n in ('rec.jsonl', 'addr.txt', 'ca.pem'))
    p = subprocess.Popen([fake, '-scenario', scen, '-rec', rec, '-ca', ca, '-addr', addr])
    try:
        for _ in range(200):
            if os.path.exists(addr) and open(addr).read().strip():
                break
            time.sleep(0.05)
        a = dict(l.split('=', 1) for l in open(addr).read().split())
        W = os.path.join(d, 'w'); os.makedirs(W + '/home')
        for k, v in c.get('files', {}).items():
            fp = os.path.join(W, k); os.makedirs(os.path.dirname(fp), exist_ok=True)
            open(fp, 'w').write(v.replace('{{PLAIN}}', a['plain']))
        env = {'HOME': W + '/home', 'PATH': '/usr/bin:/bin', 'TMPDIR': d,
               'HTTPS_PROXY': 'http://' + a['proxy'], 'SSL_CERT_FILE': ca,
               'GOOGLE_SDK_GO_LOGGING_LEVEL': level}
        fb = os.path.join(d, 'fallback.log')
        if binary == RUST:
            env['RUST_ANYTHING_FALLBACK_LOG'] = fb
        for k, v in c.get('env', {}).items():
            env[k] = v.replace('{{W}}', W).replace('{{PLAIN}}', a['plain'])
        sc = json.load(open(scen))
        args = [x.replace('{{W}}', W) for x in c['args']]
        args = ['out', '-t', 'json'] + args[1:] if args[0] == 'out' else args
        try:
            r = subprocess.run([binary] + args, env=env, capture_output=True, cwd=W,
                               timeout=20 if c['name'] in FOREVER else 120)
            if os.path.exists(fb) and os.path.getsize(fb):
                return 'fallback', b'', open(fb, 'rb').read()
            err = r.stderr.replace(W.encode(), b'W').replace(a['plain'].encode(), b'PLAIN')
            return r.returncode, r.stdout.replace(W.encode(), b'W'), norm(err, binary == GO)
        except subprocess.TimeoutExpired as e:
            # Retried forever by both: compare the distinct lines seen so far.
            lines = sorted(set(norm((e.stderr or b'').replace(W.encode(), b'W'),
                                    binary == GO).split(b'\n')))
            return 'timeout', b'', b'\n'.join(lines)
    finally:
        p.kill(); p.wait()
        import shutil; shutil.rmtree(d, ignore_errors=True)


def main():
    a = sys.argv[1:]
    fake = os.path.abspath(a[0])
    levels = a[a.index('--levels') + 1].split(',') if '--levels' in a else ['debug', 'DEBUG', 'info', 'warn', 'error', 'verbose']
    only = a[a.index('--only') + 1].split(',') if '--only' in a else None
    jobs = int(a[a.index('-j') + 1]) if '-j' in a else 4
    cdir = a[a.index('--cases') + 1] if '--cases' in a else os.path.join(HERE, '../fixtures/cases')
    cases = []
    for f in sorted(os.listdir(cdir)):
        c = json.load(open(os.path.join(cdir, f)))
        if c['name'].startswith('emu_') or (only and c['name'] not in only):
            continue
        for lv in levels:
            cases.append((c, lv))

    def one(x):
        c, lv = x
        g = run(GO, c, lv, fake); r = run(RUST, c, lv, fake)
        return c['name'], lv, g, r

    tot = {'identical': 0, 'declined': 0, 'mismatch': 0}
    lines = 0
    with ThreadPoolExecutor(jobs) as ex:
        for name, lv, g, r in ex.map(one, cases):
            if r[0] == 'fallback':
                tot['declined'] += 1; print('DECLINED', name, lv, r[2][:200]); continue
            if g == r:
                tot['identical'] += 1; lines += g[2].count(b'{"timestamp"')
            else:
                tot['mismatch'] += 1
                print('MISMATCH', name, lv)
                print(' go  :', g[0], g[2].decode('utf-8', 'replace')[:3000])
                print(' rust:', r[0], r[2].decode('utf-8', 'replace')[:3000])
    print('TOTAL', tot, 'log lines compared:', lines)
    sys.exit(1 if tot['mismatch'] else 0)


if __name__ == '__main__':
    main()
