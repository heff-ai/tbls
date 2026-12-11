#!/usr/bin/env python3
"""Front-door proof for Databricks: Go `./tbls` vs the Rust front door
(`rust/app/target/debug/tbls`) against the scripted workspace (`examples/mockserver.rs`,
scenarios of ../fixtures/*/scenario.json), reached over HTTPS through an HTTP CONNECT proxy
and a TLS terminator with a throw-away CA (rust/scripts/tlsfront.go.txt; HTTPS_PROXY and
SSL_CERT_FILE are set for both binaries), over the command matrix of
rust/scripts/frontdoor_matrix.py (via frontdoor_cloud.py). Every command gets a fresh mock;
stdout, stderr, exit code, written files, the requests the mock saw (normalized by the mock)
and the CONNECT targets are compared.

ADR-019: the front door sets TelemetryPolicy::Off, so databricks-sql-go's usage upload
(`/telemetry-ext`, only when the workspace enables `enableTelemetryForGoDriver`) and the
feature-flag GET that decides it (`/api/2.0/connector-service/feature-flags/...`) are left
out of the comparison and counted (Rust must send neither); everything else must be identical.

usage: frontdoor.py [results.json] [-j N] [--only case,case]
needs: cargo build --example mockserver (this crate); tlsfront built at $TLSFRONT
       (default <scratch>/fdx/tlsfront/tlsfront).
"""
import json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
sys.path.insert(0, os.path.join(CRATE, '../scripts'))
import frontdoor_cloud as fc  # noqa: E402
import frontdoor_matrix as fm  # noqa: E402

FX = os.path.join(CRATE, 'tests/fixtures')
MOCK = os.path.join(CRATE, 'target/debug/examples/mockserver')
TLSFRONT = os.environ.get('TLSFRONT', '/tmp/claude-0/s/471792556918/scratchpad/fdx/tlsfront/tlsfront')
FULL = {'basic', 'catalog_mode', 'nested', 'sample_tpch', 'sample_nested', 'cloudfetch', 'm2m',
        'unsupported_telemetry_enabled'}
TELEMETRY = {'go': 0, 'rust': 0, 'fallback': 0, 'go_log_lines': 0, 'go_flags': 0, 'rust_flags': 0}
FLAGS = '/api/2.0/connector-service/feature-flags/'
# gohttp cannot send a request body of unknown length chunked (README, "Deviations to
# approve"): the SDK's OAuth token request goes out with Content-Length where Go sends
# Transfer-Encoding: chunked. The framing headers of form posts are left out of the
# comparison (the decoded bodies are still compared) and the Go chunked requests counted.
FRAMING = {'go_chunked': 0}


def strip_framing(r, side):
    h = r.get('headers', {})
    if h.get('Content-Type') == 'application/x-www-form-urlencoded':
        if h.get('Transfer-Encoding') == 'chunked' and side == 'go':
            FRAMING['go_chunked'] += 1
        h = {k: v for k, v in h.items() if k not in ('Content-Length', 'Transfer-Encoding')}
        r = dict(r, headers=h)
    return r
# Go's net/http logs this for every telemetry upload the mock answers with an error (the
# exporter's retrying client returns a response and an error); part of the dropped upload.
RT_LINE = '[0-9/]{10} [0-9:]{8} RoundTripper returned a response & error; ignoring response\n'


STAMP = re.compile(r'^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ', re.M)


# ADR-019: User-Agent tokens the port does not send (databricks-sdk-go's go/, os/, upstream/,
# upstream-version/, auth/, cicd/, runtime/, agent/, meta-harness/; databricks-sql-go's
# agent/). Removed from the requests of Go's runs only; the port's are compared as sent.
ADR019_DROPPED = ('go/', 'os/', 'upstream/', 'upstream-version/', 'auth/', 'cicd/', 'runtime/',
                  'agent/', 'meta-harness/')


def adr019_go(r):
    h = r.get('headers')
    ua = h.get('User-Agent') if isinstance(h, dict) else None
    if isinstance(ua, str) and ua.startswith(('unknown/0.0.0 databricks-sdk-go/',
                                               'godatabrickssqlconnector/')):
        ua = ' '.join(t for t in ua.split(' ') if not t.startswith(ADR019_DROPPED))
        r = dict(r, headers=dict(h, **{'User-Agent': ua}))
    return r


# databricks-sdk-go's unmarshal errors end with a request/response dump (random
# traceparent); the port ends the text before it (README, "Deviations").
REQUEST_LOG = re.compile(r'\. Request log:\n```\n.*?\n```', re.S)


def norm(s):
    # Go's log.Printf time stamps (databricks-sdk-go's [WARN] lines)
    return REQUEST_LOG.sub('', STAMP.sub('<stamp> ', s))


def telemetry_norm(s):
    t = norm(re.sub(RT_LINE, '', s))
    TELEMETRY['go_log_lines'] += s.count('RoundTripper returned') - t.count('RoundTripper returned')
    return t


def hook_for(scenario, unordered):
    def hook(step, env):
        side = 'rust' if 'RUST_ANYTHING_FALLBACK_LOG' in env else 'go'
        d = tempfile.mkdtemp(prefix='fddbx-')
        lf, af, ca = (os.path.join(d, n) for n in ('log.json', 'addr', 'ca.pem'))
        m = subprocess.Popen([MOCK, scenario, lf], stdout=subprocess.PIPE, text=True)
        addr = m.stdout.readline().strip()
        t = subprocess.Popen([TLSFRONT, '-upstream', addr, '-ca', ca, '-addr', af,
                              '-log', os.path.join(d, 'connects')])
        for _ in range(500):
            if os.path.exists(af):
                break
            time.sleep(0.01)
        a = dict(x.split('=', 1) for x in open(af).read().split())
        # SDK fixtures: @MOCK@ (a localhost metadata service), @FILES@ (tests/sdkfiles).
        for k, v in list(env.items()):
            env[k] = v.replace('@MOCK@', addr).replace('@FILES@', os.path.join(CRATE, 'tests/sdkfiles'))
        env['HTTPS_PROXY'] = env['HTTP_PROXY'] = 'http://' + a['proxy']
        env['SSL_CERT_FILE'] = ca

        def done():
            # The mock rewrites its log every 20 ms: wait until it stops changing (a loaded
            # machine can delay the last rewrite well past 20 ms).
            last, same = None, 0
            for _ in range(100):
                time.sleep(0.05)
                cur = os.path.getmtime(lf) if os.path.exists(lf) else None
                same = same + 1 if cur == last else 0
                last = cur
                if same >= 6:
                    break
            t.kill(); t.wait(); m.kill(); m.wait()
            log = json.load(open(lf)) if os.path.exists(lf) else []
            tele = [r for r in log if '/telemetry-ext' in r['target']]
            flags = [r for r in log if r['target'].startswith(FLAGS)]
            log = [strip_framing(r, side) for r in log
                   if '/telemetry-ext' not in r['target'] and not r['target'].startswith(FLAGS)]
            if side == 'go':
                log = [adr019_go(r) for r in log]
            s = side
            fb = env.get('RUST_ANYTHING_FALLBACK_LOG')
            if fb and os.path.exists(fb) and os.path.getsize(fb) > 0:
                s = 'fallback'
            TELEMETRY[s] += len(tele)
            if s != 'fallback':
                TELEMETRY[s + '_flags'] += len(flags)
            # D8: Go sends the session-parameter map of OpenSession in random order.
            for r in log:
                b = r.get('body')
                if isinstance(b, str) and ' 4:map(' in b:
                    i = b.index(' 4:map(') + 7
                    j = b.index(') ', i)
                    ents = re.split(r',(?=")', b[i:j])
                    r['body'] = b[:i] + ','.join(sorted(ents)) + b[j:]
            if unordered:
                log = sorted(log, key=lambda r: json.dumps(r, sort_keys=True))
            cf = os.path.join(d, 'connects')
            conns = sorted(set(open(cf).read().split('\n'))) if os.path.exists(cf) else []
            shutil.rmtree(d, ignore_errors=True)
            return {'requests': log, 'connects': conns}
        return done
    return hook


def flags_failing(scen):
    ff = json.load(open(scen)).get('feature_flags')
    return ff is not None and ff.get('status', 200) >= 500


def cases():
    out = []
    for name in sorted(os.listdir(FX)):
        cf = os.path.join(FX, name, 'case.json')
        if not os.path.exists(cf):
            continue
        c = json.load(open(cf))
        steps, files = fm.matrix(c['dsn'])
        if name not in FULL:
            steps = fc.core(steps)
        scen = os.path.join(FX, name, 'scenario.json')
        flags = json.load(open(scen)).get('feature_flags', {}).get('body') or {}
        flags = flags if isinstance(flags, dict) else {}
        telemetry = any(f.get('name', '').endswith('enableTelemetryForGoDriver') and f.get('value') == 'true'
                        for f in (flags.get('flags') or []) if isinstance(f, dict))
        # A failing feature-flag GET makes Go's net/http log the same RoundTripper line when
        # the retrying client gives up; the front door sends no such GET (ADR-019).
        telemetry = telemetry or flags_failing(scen)
        out.append(fc.Case(name, steps, files, dict(c.get('env', {})),
                           hook_for(scen, c.get('unordered')),
                           telemetry_norm if telemetry else norm, 240))
    return out


if __name__ == '__main__':
    # Go orders relations of one child table at random (map range + sort.Slice, see the
    # crate README); the TPC-H sample has two such tables.
    code = fc.run(cases(), sys.argv[1:], go_reruns={'sample_tpch': 8})
    print('ADR-019 /telemetry-ext uploads left out: go=%(go)d rust=%(rust)d (declined steps, run by '
          'Go: %(fallback)d); Go RoundTripper log lines of the uploads: %(go_log_lines)d' % TELEMETRY)
    print('ADR-019 feature-flag GETs left out: go=%(go_flags)d rust=%(rust_flags)d' % TELEMETRY)
    print('framing: Go chunked form posts (Rust: Content-Length): %(go_chunked)d' % FRAMING)
    sys.exit(1 if code or TELEMETRY['rust'] or TELEMETRY['rust_flags'] else 0)
