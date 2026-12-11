#!/usr/bin/env python3
"""Logging proof for Spanner (GOOGLE_SDK_GO_LOGGING_LEVEL, GOOGLE_CLOUD_SPANNER_*_LOG_CLIENT_OPTIONS,
GRPC_GO_LOG_*): Go `./tbls` vs the front door, `out -t json` (and `diff` of two DSNs in one
process), comparing exit status, stdout and stderr.

Sources: the Cloud Spanner emulator (`--emulator host:port`, ../emulator/setup.py run), the
scripted server (`--scripted host:port`: fakespanner.go.txt with ../fake/scenarios.json; every
scenario), and, with `--google`, the real spanner.googleapis.com with fake credentials (a
service account: self-signed JWT; an authorized user: Google's token endpoint refuses it),
SPANNER_DISABLE_BUILTIN_METRICS=true (the metrics export and its log lines are not reproduced,
ADR-019).

stderr is normalized only where Go itself is not deterministic: slog `timestamp`s and log.Printf
date prefixes (checked for Go's shape first), member order inside `"headers":{...}` (a Go map),
the process's random request-id part, server clock values (createTime / approximateLastUseTime,
`Date` headers), JWT `iat`/`exp`/signatures, and for --google the token endpoint's response
headers (Go speaks HTTP/2 to Google, gohttp HTTP/1.1: a known transport difference).

usage: logcmp.py [--emulator H:P] [--scripted H:P] [--google] [-j N]
"""
import base64, json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '../../../../..'))
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')
TS = re.compile(rb'^\{"timestamp":"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d))"')
PRINTF = re.compile(rb'^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ')
REQ_ID = re.compile(rb'1\.[0-9a-f]{16}\.')
SRV_TIME = re.compile(rb'"(createTime|approximateLastUseTime)":"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z"')
SESS = re.compile(rb'/sessions/[0-9]+')
JWT = re.compile(rb'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
TOKEN_RESP = re.compile(rb'("message":"3LO token response","response":\{"status":"\d+",)"headers":\{.*?\},"payload"')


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
    i += 1
    while b[i:i + 1] != b'"':
        i += 2 if b[i:i + 1] == b'\\' else 1
    return i + 1


# ADR-019: the port does not send `x-goog-api-client` (Spanner's gl-go/gccl/gapic/gax/grpc/pb
# and the auth library's google-byoid-sdk usage metrics); removed from Go's lines only.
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


def norm(stderr, google=False, go=False):
    lines = []
    for l in stderr.split(b'\n'):
        m = TS.match(l)
        if m:
            l = b'{"timestamp":"TS"' + l[m.end():]
            l = sort_headers(l, ADR019_DROPPED if go else ())
            l = SRV_TIME.sub(rb'"\1":"T"', l)
            l = JWT.sub(jwt_norm, l)
            if google:
                l = TOKEN_RESP.sub(rb'\1"headers":"H","payload"', l)
        elif l.startswith(b'{"timestamp"'):
            l = b'BAD TIMESTAMP ' + l
        else:
            l = PRINTF.sub(b'DATE ', l)
        l = REQ_ID.sub(b'1.R.', l)
        l = SESS.sub(b'/sessions/N', l)
        lines.append(l)
    return b'\n'.join(lines)


def run(binary, args, env, google, timeout=120):
    d = tempfile.mkdtemp(prefix='splog-')
    fb = os.path.join(d, 'fallback.log')
    e = {'HOME': d, 'PATH': '/usr/bin:/bin', 'TMPDIR': d}
    for k in ('HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy', 'SSL_CERT_FILE'):
        if google and os.environ.get(k):
            e[k] = os.environ[k]
    e.update({k: v.replace('{{D}}', d) for k, v in env.items() if k != '_files'})
    if binary == RUST:
        e['RUST_ANYTHING_FALLBACK_LOG'] = fb
    for k, v in env.get('_files', {}).items():
        open(os.path.join(d, k), 'w').write(v)
    args = [a.replace('{{D}}', d) for a in args]
    try:
        r = subprocess.run([binary] + args, env=e, capture_output=True, cwd=d, timeout=timeout)
        if os.path.exists(fb) and os.path.getsize(fb):
            return ('fallback', b'', open(fb, 'rb').read())
        return (r.returncode, REQ_ID.sub(b'1.R.', r.stdout.replace(d.encode(), b'D')),
                norm(r.stderr.replace(d.encode(), b'D'), google, binary != RUST))
    except subprocess.TimeoutExpired:
        return ('timeout', b'', b'')
    finally:
        shutil.rmtree(d, ignore_errors=True)


LEVELS = [{'GOOGLE_SDK_GO_LOGGING_LEVEL': v} for v in ('debug', 'DEBUG', 'info', 'warn', 'error', 'trace')]
OPTS = [{'GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS': 'true'},
        {'GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS': 'false', 'GOOGLE_CLOUD_SPANNER_DISABLE_LOG_CLIENT_OPTIONS': 'false'},
        {'GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS': 'x', 'GOOGLE_CLOUD_SPANNER_DISABLE_LOG_CLIENT_OPTIONS': 'F'},
        {'GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS': '1', 'SPANNER_DISABLE_BUILTIN_METRICS': 'true'},
        {'GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS': 'T', 'SPANNER_DISABLE_BUILTIN_METRICS': 'yes',
         'SPANNER_DISABLE_DIRECT_ACCESS_GRPC_BUILTIN_METRICS': 'FALSE'},
        {'GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS': 'TRUE', 'SPANNER_DISABLE_DIRECT_ACCESS_GRPC_BUILTIN_METRICS': 'true'},
        {'GOOGLE_CLOUD_SPANNER_DISABLE_LOG_CLIENT_OPTIONS': '0', 'GOOGLE_SDK_GO_LOGGING_LEVEL': 'debug',
         'SPANNER_ENABLE_END_TO_END_TRACING': 'true', 'SPANNER_DISABLE_AFE_SERVER_TIMING': 'false'}]
GRPC = [{'GRPC_GO_LOG_SEVERITY_LEVEL': v, 'GRPC_GO_LOG_VERBOSITY_LEVEL': '99', 'GRPC_GO_LOG_FORMATTER': f}
        for v, f in (('error', 'json'), ('ERROR', ''), ('', 'JSON'), ('fatal', ''), ('Warning', 'json'), ('debug', ''))]
DECLINED_ENV = [{'GRPC_GO_LOG_SEVERITY_LEVEL': 'info'}, {'GRPC_GO_LOG_SEVERITY_LEVEL': 'WARNING'},
                {'GOOGLE_SDK_GO_LOGGING_LEVEL': 'warn', 'GOOGLE_SDK_GO_EXPERIMENTAL_LOGGING': 'true'}]


def cases(opts):
    out = []
    if opts.get('emulator'):
        h = opts['emulator']
        dsns = [l.strip() for l in open(os.path.join(HERE, '../emulator/dsns.txt')) if l.strip()]
        for d in dsns:
            for env in LEVELS + OPTS + GRPC:
                out.append(('emu ' + d, ['out', '-t', 'json', d], dict(env, SPANNER_EMULATOR_HOST=h)))
        m, r = dsns[0], dsns[2]
        for env in LEVELS[:1] + OPTS[:1]:
            out.append(('emu diff', ['diff', m, r], dict(env, SPANNER_EMULATOR_HOST=h)))
        for env in DECLINED_ENV:
            out.append(('emu declined', ['out', '-t', 'json', dsns[0]], dict(env, SPANNER_EMULATOR_HOST=h)))
    if opts.get('scripted'):
        h = opts['scripted']
        scen = json.load(open(os.path.join(HERE, '../fake/scenarios.json')))
        for name in sorted(scen):
            if 'forever' in name or name.startswith('_'):
                continue
            for env in (LEVELS[0], OPTS[0]):
                out.append(('fake ' + name, ['out', '-t', 'json', 'spanner://p/i/' + name],
                            dict(env, SPANNER_EMULATOR_HOST=h)))
    if opts.get('google'):
        key = open(os.path.join(HERE, '../testkey.pem')).read()
        sa = json.dumps({'type': 'service_account', 'project_id': 'proj', 'private_key_id': 'kid1',
                         'private_key': key, 'client_email': 'svc@proj.iam.gserviceaccount.com',
                         'client_id': '1', 'token_uri': 'https://oauth2.googleapis.com/token'})
        user = json.dumps({'type': 'authorized_user', 'client_id': 'cid', 'client_secret': 'csec',
                           'refresh_token': 'rtok'})
        for cname, c in (('sa', sa), ('user', user)):
            for env in (LEVELS[0], LEVELS[3], OPTS[0], dict(LEVELS[0], **OPTS[0])):
                e = dict(env, SPANNER_DISABLE_BUILTIN_METRICS='true', _files={'c.json': c})
                out.append(('google ' + cname, ['out', '-t', 'json',
                                                'spanner://tbls-fake-project/i/d?creds={{D}}/c.json'], e))
            e = dict(LEVELS[0], SPANNER_DISABLE_BUILTIN_METRICS='true', _files={'c.json': c})
            out.append(('google diff ' + cname, ['diff', 'spanner://tbls-fake-project/i/d?creds={{D}}/c.json',
                                                 'spanner://tbls-fake-project/i/e'], e))
    return out


def main():
    a = sys.argv[1:]
    opts = {k: a[a.index('--' + k) + 1] for k in ('emulator', 'scripted') if '--' + k in a}
    opts['google'] = '--google' in a
    jobs = int(a[a.index('-j') + 1]) if '-j' in a else 4
    tot = {'identical': 0, 'declined': 0, 'mismatch': 0}
    lines = 0

    def one(c):
        label, args, env = c
        g = run(GO, args, env, opts['google'])
        r = run(RUST, args, env, opts['google'])
        return label, args, env, g, r

    with ThreadPoolExecutor(jobs) as ex:
        for label, args, env, g, r in ex.map(one, cases(opts)):
            env = {k: v for k, v in env.items() if k != '_files'}
            if r[0] == 'fallback':
                tot['declined'] += 1
                print('DECLINED', label, env, r[2][:160])
                continue
            if g == r:
                tot['identical'] += 1
                lines += g[2].count(b'\n') + (1 if g[2] else 0)
            else:
                tot['mismatch'] += 1
                print('MISMATCH', label, args, env)
                print(' go  :', g[0], g[2].decode('utf-8', 'replace')[:2500])
                print(' rust:', r[0], r[2].decode('utf-8', 'replace')[:2500])
    print('TOTAL', tot, 'stderr lines compared:', lines)
    sys.exit(1 if tot['mismatch'] else 0)


if __name__ == '__main__':
    main()
