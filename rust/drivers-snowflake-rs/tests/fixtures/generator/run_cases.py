#!/usr/bin/env python3
"""Run every case of tests/fixtures/cases.json through the Go probe against the Rust mock
and record the expected outputs (tests/fixtures/expected/<case>.json)."""
import json, os, subprocess, sys, tempfile, time
CRATE = '/home/user/tbls/rust/drivers-snowflake-rs'
FIX = CRATE + '/tests/fixtures'
PROBE = os.path.dirname(os.path.abspath(__file__)) + '/probe'
MOCK = CRATE + '/target/debug/examples/mock'
only = set(sys.argv[1:])
cases = json.load(open(FIX + '/cases.json'))
key = open(FIX + '/jwt_key.pkcs8.b64url').read().strip()
os.makedirs(FIX + '/expected', exist_ok=True)
for c in cases:
    if only and c['name'] not in only:
        continue
    tmp = tempfile.mkdtemp(dir='/tmp/claude-0/s/471792556918/scratchpad')
    port = '1'
    mock = None
    if c['scenario']:
        mock = subprocess.Popen([MOCK, FIX + '/scenarios/' + c['scenario'], tmp + '/port', tmp + '/log'])
        for _ in range(100):
            if os.path.exists(tmp + '/port') and open(tmp + '/port').read():
                break
            time.sleep(0.05)
        port = open(tmp + '/port').read().strip()
    dsn = c['dsn'].replace('$PORT$', port).replace('$PRIVKEY$', key)
    env = dict(os.environ)
    env.update(c.get('go_env', {}))
    t0 = time.time()
    p = subprocess.run([PROBE, 'analyze', dsn], capture_output=True, env=env, cwd=tmp)
    took = time.time() - t0
    time.sleep(0.3)
    if mock:
        mock.kill(); mock.wait()
    reqs = []
    if os.path.exists(tmp + '/log'):
        reqs = [json.loads(l) for l in open(tmp + '/log')]
    res = json.loads(p.stdout)[0]
    out = {
        'dsn': c['dsn'],
        'error': res.get('error'),
        'json': res.get('json'),
        'json_inline': res.get('json_inline'),
        'stderr': p.stderr.decode().replace(port, '$PORT$') if port != '1' else p.stderr.decode(),
        'requests': json.loads(json.dumps(reqs).replace('127.0.0.1:' + port, '127.0.0.1:$PORT$')),
    }
    if out['error'] and port != '1':
        out['error'] = out['error'].replace('127.0.0.1:' + port, '127.0.0.1:$PORT$')
    with open(FIX + '/expected/' + c['name'] + '.json', 'w') as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write('\n')
    print('%-28s %5.1fs err=%s reqs=%d' % (c['name'], took, (out['error'] or '')[:90].replace('\n', ' '), len(reqs)))
