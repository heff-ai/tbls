#!/usr/bin/env python3
"""Front-door proof for Snowflake: Go `./tbls` vs the Rust front door
(`rust/app/target/debug/tbls`) against the scripted Snowflake endpoint
(`examples/mock.rs`, scenarios of ../fixtures), over the command matrix of
rust/scripts/frontdoor_matrix.py (via frontdoor_cloud.py). Every command gets a fresh mock
on the case's port; stdout, stderr, exit code, written files and every request the mock saw
(normalized as tests/replay.rs does) are compared.

ADR-019: the front door never sends gosnowflake's client telemetry (`/telemetry/send`); those
requests and Go's `telemetry.go` log lines are left out of the comparison and counted
(Rust must send none).

usage: run.py [results.json] [-j N] [--only case,case]
needs: cargo build --example mock (this crate); go build of rust/scripts/tlsfront.go.txt at
       $TLSFRONT (default <scratch>/fdx/tlsfront/tlsfront) for the HTTPS cases.
"""
import base64, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
sys.path.insert(0, os.path.join(CRATE, '../scripts'))
import frontdoor_cloud as fc  # noqa: E402
import frontdoor_matrix as fm  # noqa: E402

FX = os.path.join(CRATE, 'tests/fixtures')
MOCK = os.path.join(CRATE, 'target/debug/examples/mock')
TLSFRONT = os.environ.get('TLSFRONT', '/tmp/claude-0/s/471792556918/scratchpad/fdx/tlsfront/tlsfront')
FULL = {'tpch_json', 'tpch_arrow', 'edge_json', 'edge_arrow', 'https_tpch'}
TELEMETRY = {'go': 0, 'rust': 0, 'go_log_lines': 0}

UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
SUBS = [
    (re.compile(r'clientStartTime=\d+'), 'clientStartTime=<ms>'),
    (re.compile(r'"timestamp":\d+'), '"timestamp":0'),
    (re.compile(r'"APPLICATION_PATH":"[^"]*"'), '"APPLICATION_PATH":"<exe>"'),
    (re.compile(r'"Stacktrace":"(\\.|[^"\\])*"'), '"Stacktrace":"<stack>"'),
]


def norm_text(s):
    s = UUID.sub('<uuid>', s)
    for r, t in SUBS:
        s = r.sub(t, s)
    return s


def norm_jwt(s):
    def rep(m):
        b = lambda x: base64.urlsafe_b64decode(x + '=' * (-len(x) % 4)).decode()
        h, p = b(m.group(1)), b(m.group(2))
        v = json.loads(p)
        p = p.replace('"iat":%d' % v['iat'], '"iat":0').replace('"exp":%d' % v['exp'], '"exp":%d' % (v['exp'] - v['iat']))
        return '"TOKEN":"JWT %s %s sig:%d"' % (h, p, len(m.group(3)))
    return re.sub(r'"TOKEN":"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)"', rep, s)


def norm_requests(log):
    main, chunks, tele = [], [], 0
    for r in log:
        target = norm_text(r['target'])
        path = target.split('?')[0]
        if path == '/telemetry/send':
            tele += 1
            continue
        hs = ['%s: %s' % (k, '<n>' if k.lower() == 'content-length' else v) for k, v in r['headers']]
        text = '%s %s\n%s\n\n%s' % (r['method'], target, '\n'.join(hs), norm_jwt(norm_text(r['body'])))
        (chunks if path.startswith('/chunks/') else main).append(text)
    return main + sorted(chunks), tele


TIME = re.compile(r'^time=\S+ ', re.M)
DUR = re.compile(r'Connection failed after \S+ milliseconds')


def norm(s):
    lines = s.splitlines(True)
    kept = [l for l in lines if 'source=telemetry.go:' not in l]
    TELEMETRY['go_log_lines'] += len(lines) - len(kept)
    s = ''.join(kept)
    return norm_text(DUR.sub('Connection failed after D milliseconds', TIME.sub('time=T ', s)))


def hook_for(scenario, port, https):
    def hook(step, env):
        side = 'rust' if 'RUST_ANYTHING_FALLBACK_LOG' in env else 'go'
        if scenario is None:
            return lambda: {'requests': []}
        d = tempfile.mkdtemp(prefix='fdsf-')
        pf, lf = os.path.join(d, 'port'), os.path.join(d, 'log')
        m = subprocess.Popen([MOCK, scenario, pf, lf, str(port)])
        procs = [m]
        for _ in range(400):
            if os.path.exists(pf) and open(pf).read().strip():
                break
            time.sleep(0.01)
        if https:
            af, ca = os.path.join(d, 'addr'), os.path.join(d, 'ca.pem')
            t = subprocess.Popen([TLSFRONT, '-upstream', '127.0.0.1:%d' % port, '-ca', ca, '-addr', af,
                                  '-log', os.path.join(d, 'connects')])
            procs.append(t)
            for _ in range(400):
                if os.path.exists(af):
                    break
                time.sleep(0.01)
            a = dict(x.split('=', 1) for x in open(af).read().split())
            env['HTTPS_PROXY'] = 'http://' + a['proxy']
            if https == 'trusted':
                env['SSL_CERT_FILE'] = ca

        def done():
            time.sleep(0.05)
            for p in procs:
                p.kill(); p.wait()
            log = [json.loads(l) for l in open(lf)] if os.path.exists(lf) else []
            reqs, tele = norm_requests(log)
            TELEMETRY[side] += tele
            cf = os.path.join(d, 'connects')
            conns = sorted(set(open(cf).read().split('\n'))) if os.path.exists(cf) else []
            shutil.rmtree(d, ignore_errors=True)
            return {'requests': reqs, 'connects': conns}
        return done
    return hook


def cases():
    key = open(os.path.join(FX, 'jwt_key.pkcs8.b64url')).read().strip()
    out = []
    defs = json.load(open(os.path.join(FX, 'cases.json')))
    tpch = os.path.join(FX, 'scenarios/tpch_arrow.json')
    # HTTPS through a CONNECT proxy to a TLS terminator (trusted test CA / untrusted)
    defs.append({'name': 'https_tpch', 'scenario': 'tpch_arrow.json', 'https': 'trusted',
                 'dsn': 'sf://tbls_user:secret@myaccount.snowflakecomputing.com/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount',
                 'go_env': {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'true'}})
    defs.append({'name': 'https_untrusted_ca', 'scenario': 'tpch_arrow.json', 'https': 'untrusted',
                 'dsn': 'sf://tbls_user:secret@myaccount.snowflakecomputing.com/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&loginTimeout=1',
                 'go_env': {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'true'}})
    # platform detection on (this sandbox's environment, metadata endpoints)
    defs.append({'name': 'tpch_json_platform_detection', 'scenario': 'tpch_json.json', 'go_env': {},
                 'dsn': 'sf://tbls_user:secret@127.0.0.1:$PORT$/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&protocol=http'})
    assert tpch
    for c in defs:
        port = fc.free_port()
        dsn = c['dsn'].replace('$PORT$', str(port)).replace('$PRIVKEY$', key)
        steps, files = fm.matrix(dsn)
        if c['name'] not in FULL:
            steps = fc.core(steps)
        scen = os.path.join(FX, 'scenarios', c['scenario']) if c['scenario'] else None
        out.append(fc.Case(c['name'], steps, files, dict(c.get('go_env', {})),
                           hook_for(scen, port, c.get('https')), norm, 180))
    return out


if __name__ == '__main__':
    code = fc.run(cases(), sys.argv[1:])
    print('ADR-019 telemetry uploads left out: go=%(go)d rust=%(rust)d, Go telemetry log lines=%(go_log_lines)d' % TELEMETRY)
    sys.exit(1 if code or TELEMETRY['rust'] else 0)
