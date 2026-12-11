#!/usr/bin/env python3
"""Differential end-to-end runner for the github:// datasource.

Each case runs the Go reference ./tbls and the Rust front door (rust/app/target/debug/tbls,
with RUST_ANYTHING_FALLBACK_LOG to see declines), each against a fresh fakegh (scripted
GitHub REST API over HTTPS + HTTP). Compared: stdout, stderr, exit status, and every request
the fake received (scheme, method, URI, Host, protocol, ALPN, all headers).

usage: e2e.py <fakegh binary> <cases.json> <results.json> [-j N] [--only a,b]
"""
import json, os, re, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

REPO = '/home/user/tbls'
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')

# Time-dependent parts of go-github's texts (the case files say which apply).
TIME_RES = [
    (re.compile(r'\[rate reset in \d+m\d\ds\]'), '[rate reset in <T>]'),
    (re.compile(r'\[rate reset in \d+s\]'), '[rate reset in <T>]'),
    (re.compile(r'\[rate limit was reset \d+m\d\ds ago\]'), '[rate limit was reset <T> ago]'),
    (re.compile(r'\[retry after (\d+h)?(\d+m)?\d+s\]'), '[retry after <T>]'),
    (re.compile(r'until \d{4}-\d\d-\d\d \d\d:\d\d:\d\d \+0000 UTC'), 'until <UTC>'),
]


def run(fake, case, binary):
    work = tempfile.mkdtemp(prefix='ghe2e-')
    home = os.path.join(work, 'home')
    os.makedirs(home)
    for name, content in case.get('files', {}).items():
        p = os.path.join(work, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'w').write(content)
    # Executable files (fake `gh` programs): {{W}} is the work directory.
    for name, content in case.get('xfiles', {}).items():
        p = os.path.join(work, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'w').write(content.replace('{{W}}', work))
        os.chmod(p, case.get('xmode', {}).get(name, 0o755))
    scen = os.path.join(work, 'scen.json')
    json.dump({'routes': case.get('routes', [])}, open(scen, 'w'))
    fp = subprocess.Popen([fake, '-scenario', scen, '-dir', work])
    try:
        addr = os.path.join(work, 'addr.txt')
        for _ in range(200):
            if os.path.exists(addr):
                break
            time.sleep(0.05)
        a = dict(x.split('=', 1) for x in open(addr).read().split())

        def sub(s):
            s = s.replace('{{TLSPORT}}', a['tls'].split(':')[1]).replace('{{PLAINPORT}}', a['plain'].split(':')[1])
            return s.replace('{{TLS}}', a['tls']).replace('{{PLAIN}}', a['plain']).replace('{{W}}', work)

        # Files whose content names the fake's ports ({{TLSPORT}}, ...), e.g. gh's hosts.yml.
        for name, content in case.get('subfiles', {}).items():
            p = os.path.join(work, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, 'w').write(sub(content))
        for name in case.get('dirs', []):
            os.makedirs(os.path.join(work, name), exist_ok=True)
        env = {'HOME': home, 'PATH': '/usr/bin:/bin', 'SSL_CERT_FILE': os.path.join(work, 'ca.pem'),
               'TZ': 'UTC'}
        for k, v in case.get('env', {}).items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = sub(v)
        fb = os.path.join(work, 'fallback.log')
        if binary == RUST:
            env['RUST_ANYTHING_FALLBACK_LOG'] = fb
        args = [sub(x) for x in case.get('cmd', ['out', '-t', 'json'])]
        if case['dsn']:
            args.append(sub(case['dsn']))
        args += [sub(x) for x in case.get('post', [])]
        t0 = time.time()
        try:
            p = subprocess.run([binary] + args, cwd=work, env=env, capture_output=True, stdin=subprocess.DEVNULL,
                               timeout=case.get('timeout', 60))
            out, err, code = p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace'), p.returncode
        except subprocess.TimeoutExpired:
            out, err, code = '', 'TIMEOUT', -999
        dt = time.time() - t0
    finally:
        fp.kill()
        fp.wait()
    docs = {}
    out_dir = os.path.join(work, 'out')
    if os.path.isdir(out_dir):
        for f in sorted(os.listdir(out_dir)):
            docs[f] = open(os.path.join(out_dir, f), errors='replace').read()
    rec = os.path.join(work, 'rec.jsonl')
    reqs = [json.loads(x) for x in open(rec)] if os.path.exists(rec) else []
    declined = os.path.exists(fb) and os.path.getsize(fb) > 0

    def norm(s):
        s = s.replace(work, '{{W}}').replace(a['tls'], '{{TLS}}').replace(a['plain'], '{{PLAIN}}')
        tls_port, plain_port = a['tls'].split(':')[1], a['plain'].split(':')[1]
        s = s.replace('localhost:' + tls_port, 'localhost:{{TLSPORT}}')
        s = s.replace('localhost:' + plain_port, 'localhost:{{PLAINPORT}}')
        # Any other spelling of the listeners' ports (LOCALHOST:<p>, [::1]:<p>).
        s = s.replace(':' + tls_port, ':{{TLSPORT}}').replace(':' + plain_port, ':{{PLAINPORT}}')
        tv = case.get('timevar')
        if tv:
            for r, t in TIME_RES:
                if tv == 'all' or not t.startswith('until'):
                    s = r.sub(t, s)
        return s

    reqs = json.loads(norm(json.dumps(reqs)))
    shutil.rmtree(work, ignore_errors=True)
    docs = {k: norm(v) for k, v in docs.items()}
    return {'docs': docs, 'stdout': norm(out), 'stderr': norm(err), 'code': code, 'requests': reqs,
            'declined': declined, 'secs': round(dt, 1)}


def main():
    a = sys.argv[1:]
    fake, cases_path, res_path = a[0], a[1], a[2]
    jobs = int(a[a.index('-j') + 1]) if '-j' in a else 4
    cases = json.load(open(cases_path))
    if '--only' in a:
        only = a[a.index('--only') + 1].split(',')
        cases = [c for c in cases if c['name'] in only]

    def one(c):
        return c, run(fake, c, GO), run(fake, c, RUST)

    rows = []
    tot = {'cases': 0, 'identical': 0, 'declined': 0, 'mismatched': 0}
    with ThreadPoolExecutor(jobs) as ex:
        for c, g, r in ex.map(one, cases):
            tot['cases'] += 1
            if r['declined']:
                verdict = 'declined'
            else:
                same = all(g[k] == r[k] for k in ('stdout', 'stderr', 'code', 'requests', 'docs'))
                verdict = 'identical' if same else 'mismatched'
            tot[verdict] += 1
            if c.get('expect') and c['expect'] != verdict:
                print('  (expected %s)' % c['expect'])
            print('%-45s %-10s go=%s rust=%s %s' % (c['name'], verdict, g['code'], r['code'],
                                                    (g['stderr'].strip() or '')[:110]), flush=True)
            if verdict == 'mismatched':
                for k in ('stdout', 'stderr', 'code', 'requests', 'docs'):
                    if g[k] != r[k]:
                        print('   %s go:   %s' % (k, json.dumps(g[k])[:1500]))
                        print('   %s rust: %s' % (k, json.dumps(r[k])[:1500]))
            rows.append({'name': c['name'], 'verdict': verdict, 'go': g, 'rust': r})
    print('TOTAL', json.dumps(tot))
    json.dump(rows, open(res_path, 'w'), indent=1)
    sys.exit(1 if tot['mismatched'] else 0)


if __name__ == '__main__':
    main()
