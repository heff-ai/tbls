#!/usr/bin/env python3
"""Front-door proof for BigQuery: Go `./tbls` vs `rust/app/target/debug/tbls` (not the bqtbls
example) through fakebq (HTTPS MITM proxy + scripted BigQuery API, see fakebq.go.txt), for
every scenario in ../fixtures/cases, over the command matrix of
rust/scripts/frontdoor_matrix.py. Each command gets a fresh fakebq (scenario state such as
`times` and retries starts over) and its recorded requests (method, host, URI, headers, body,
token exchanges) are compared too. ADR-019: the port does not send `X-Goog-Api-Client` (usage
metrics: BigQuery's `gl-go/... gccl/...`, the auth library's `google-byoid-sdk ...`), so that
header is removed from the requests of Go's runs only; the port's are compared as recorded.

usage: frontdoor.py <fakebq binary> [results.json] [-j N] [--emulator HOST:PORT]
        [--spanner HOST:PORT] [--only name,name]
  --emulator: emu_* cases forward to a live goccy/bigquery-emulator (emu_data.yaml +
              emu_setup.py) instead of their frozen responses.
  --spanner:  a Cloud Spanner emulator (../../../drivers-spanner-rs/tests/fixtures/emulator):
              adds `diff bq:// span://` and `diff span:// bq://` steps (two Google DSNs in one
              process: Go's os.Setenv from the first DSN persists for the second).
"""
import json, os, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '../../../scripts'))
import frontdoor_matrix as fm  # noqa: E402

FAKE = None
# Retried forever in Go and Rust (the token endpoint answers 500): both time out. Only a few
# commands, a short timeout, and the distinct requests (the count depends on the jittered
# backoff) are compared.
FOREVER = {'token_500': 30}


def norm(s):
    return s


def adr019_go(r):
    """Go's recorded request without the X-Goog-Api-Client usage-metrics header (ADR-019)."""
    h = r.get('headers')
    if isinstance(h, dict):
        r = dict(r, headers={k: v for k, v in h.items() if k.lower() != 'x-goog-api-client'})
    return r


def fake_hook(scenario, distinct=False):
    """Starts fakebq for one step; returns a closure that stops it and returns the requests."""
    def hook(step, env):
        d = tempfile.mkdtemp(prefix='fdbq-')
        scen = os.path.join(d, 's.json'); json.dump(scenario, open(scen, 'w'))
        rec, addr, ca = (os.path.join(d, n) for n in ('rec.jsonl', 'addr.txt', 'ca.pem'))
        p = subprocess.Popen([FAKE, '-scenario', scen, '-rec', rec, '-ca', ca, '-addr', addr])
        for _ in range(200):
            if os.path.exists(addr) and open(addr).read().strip():
                break
            time.sleep(0.05)
        a = dict(l.split('=', 1) for l in open(addr).read().split())
        env['HTTPS_PROXY'] = 'http://' + a['proxy']
        env['SSL_CERT_FILE'] = ca
        for k in list(env):
            env[k] = env[k].replace('{{PLAIN}}', a['plain'])

        go_side = 'RUST_ANYTHING_FALLBACK_LOG' not in env

        def done():
            p.kill(); p.wait()
            reqs = [json.loads(l) for l in open(rec)] if os.path.exists(rec) else []
            if go_side:
                reqs = [adr019_go(r) for r in reqs]
            import shutil; shutil.rmtree(d, ignore_errors=True)
            if distinct:
                return sorted({json.dumps(r, sort_keys=True) for r in reqs})
            return reqs
        return done
    return hook


def sources(args):
    cases = sorted(f for f in os.listdir(os.path.join(HERE, '../fixtures/cases')) if f.endswith('.json'))
    only = args.get('only')
    out = []
    for f in cases:
        c = json.load(open(os.path.join(HERE, '../fixtures/cases', f)))
        if only and c['name'] not in only:
            continue
        scen = c['scenario']
        if args.get('emulator') and c['name'].startswith('emu_'):
            scen = {'routes': [], 'upstream': args['emulator']}
        dsn = c['args'][1]
        other = None
        if args.get('spanner'):
            other = 'span://test-project/test-instance/main'
        steps, files = fm.matrix(dsn, other=other)
        if other:  # the reverse order: spanner first, then BigQuery in the same process
            steps.append(('diff-span-bq', ['diff', other, dsn]))
            steps.append(('diff-span-creds-bq', ['diff', other + '?creds={{W}}/home/alt.json',
                                                 dsn.split('?')[0]]))
            files['{{W}}/home/alt.json'] = ('{"type":"authorized_user","client_id":"alt",'
                                           '"client_secret":"alts","refresh_token":"altr"}')
        if '?' in dsn:  # second BigQuery DSN without creds= still sees the first one's Setenv
            steps.append(('diff-bq-bq', ['diff', dsn, dsn.split('?')[0]]))
        to = c.get('timeout', 60) * 2
        if c['name'] in FOREVER:
            keep = ('out-json', 'ls', 'doc', 'diff-span-bq')
            steps = [x for x in steps if x[0] in keep]
            to = FOREVER[c['name']]
        for k, v in c.get('files', {}).items():
            files['{{W}}/' + k] = v
        env = dict(c.get('env', {}))
        if other:
            env['SPANNER_EMULATOR_HOST'] = args['spanner']
        out.append((c['name'], steps, files, env, scen, to))
    return out


def main():
    global FAKE
    a = sys.argv[1:]
    FAKE = os.path.abspath(a[0])
    opts = {}
    for k in ('emulator', 'spanner', 'only'):
        if '--' + k in a:
            opts[k] = a[a.index('--' + k) + 1]
    if 'only' in opts:
        opts['only'] = opts['only'].split(',')
    jobs = int(a[a.index('-j') + 1]) if '-j' in a else 2
    res_path = a[1] if len(a) > 1 and not a[1].startswith('-') else None

    def one(src):
        name, steps, files, env, scen, to = src
        hook = fake_hook(scen, distinct=name in FOREVER)
        g = fm.run_seq(fm.GO, steps, files, env, norm, hook, timeout=to)
        r = fm.run_seq(fm.RUST, steps, files, env, norm, hook, timeout=to)
        return name, g, r

    rows, total = [], {'identical': 0, 'declined': 0, 'mismatch': 0}
    with ThreadPoolExecutor(jobs) as ex:
        for name, g, r in ex.map(one, sources(opts)):
            t = fm.report(name, g, r, rows)
            print('%-40s %s' % (name, t), flush=True)
            for k in t:
                total[k] += t[k]
    print('TOTAL', total)
    if res_path:
        json.dump(rows, open(res_path, 'w'), indent=1)
    sys.exit(1 if total['mismatch'] else 0)


if __name__ == '__main__':
    main()
