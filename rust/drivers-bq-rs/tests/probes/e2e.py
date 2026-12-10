#!/usr/bin/env python3
"""Runs one scenario against the Go tbls binary and the Rust bqtbls example through
fakebq (MITM proxy + scripted BigQuery API), records stdout/exit/requests for each.
usage: e2e.py <case.json> <outdir> [go|rust|both]"""
import json, os, subprocess, sys, time, shutil, tempfile

P = os.path.dirname(os.path.abspath(__file__))
FAKE = os.path.join(P, 'fakebq')
GO_TBLS = '/home/user/tbls/tbls'
RUST = '/home/user/tbls/rust/drivers-bq-rs/target/debug/examples/bqtbls'

def run(case, impl, outdir):
    work = tempfile.mkdtemp(prefix='bqe2e-')
    home = os.path.join(work, 'home'); os.makedirs(home)
    cwd = os.path.join(work, 'cwd'); os.makedirs(cwd)
    for name, content in case.get('files', {}).items():
        p = os.path.join(work, name); os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'w').write(content.replace('{{W}}', work))
    scen = os.path.join(work, 'scen.json')
    json.dump(case['scenario'], open(scen, 'w'))
    rec = os.path.join(work, 'rec.jsonl'); addr = os.path.join(work, 'addr.txt'); ca = os.path.join(work, 'ca.pem')
    fp = subprocess.Popen([FAKE, '-scenario', scen, '-rec', rec, '-ca', ca, '-addr', addr])
    try:
        for _ in range(100):
            if os.path.exists(addr): break
            time.sleep(0.05)
        a = dict(l.split('=', 1) for l in open(addr).read().split())
        env = {'HOME': home, 'PATH': '/usr/bin:/bin', 'HTTPS_PROXY': 'http://' + a['proxy'], 'SSL_CERT_FILE': ca}
        for k, v in case.get('env', {}).items():
            env[k] = v.replace('{{W}}', work).replace('{{PLAIN}}', a['plain'])
        args = [x.replace('{{W}}', work) for x in case['args']]
        if impl == 'go':
            cmd = [GO_TBLS] + (['out', '-t', 'json'] if args[0] == 'out' else ['doc', '-f']) + args[1:]
        else:
            cmd = [RUST] + args
        t0 = time.time()
        try:
            p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=case.get('timeout', 60))
            out, err, code = p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace'), p.returncode
        except subprocess.TimeoutExpired as e:
            out, err, code = (e.stdout or b'').decode('utf-8', 'replace'), 'TIMEOUT', -999
        dt = time.time() - t0
    finally:
        fp.kill(); fp.wait()
    reqs = [json.loads(l) for l in open(rec)] if os.path.exists(rec) else []
    docs = {}
    if args[0] == 'doc':
        d = args[2] if len(args) > 2 and not args[2].startswith('-') else None
        d = os.path.join(cwd, d) if d and not os.path.isabs(d) else d
        if d and os.path.isdir(d):
            for f in sorted(os.listdir(d)):
                if f.endswith('.md') or f.endswith('.json'):
                    docs[f] = open(os.path.join(d, f)).read()
    res = {'stdout': out.replace(work, '{{W}}'), 'stderr': err.replace(work, '{{W}}'), 'code': code, 'requests': reqs, 'docs': docs, 'secs': round(dt, 1)}
    shutil.rmtree(work, ignore_errors=True)
    return res

if __name__ == '__main__':
    case = json.load(open(sys.argv[1]))
    which = sys.argv[3] if len(sys.argv) > 3 else 'both'
    out = {}
    for impl in (['go', 'rust'] if which == 'both' else [which]):
        out[impl] = run(case, impl, sys.argv[2])
    json.dump(out, open(sys.argv[2], 'w'), indent=1, sort_keys=True)
