#!/usr/bin/env python3
import json, sys, difflib
def norm_reqs(rs):
    return [r for r in rs]
bad = 0
for f in sys.argv[1:]:
    r = json.load(open(f))
    g, x = r['go'], r['rust']
    diffs = []
    for k in ('stdout', 'code', 'docs'):
        if g[k] != x[k]:
            diffs.append(k)
    if g['requests'] != x['requests']:
        diffs.append('requests')
    if x['code'] == 3:
        diffs.append('UNSUPPORTED:' + x['stderr'].strip()[:200])
    status = 'OK' if not diffs else 'DIFF ' + ','.join(diffs)
    if diffs and not (len(diffs) == 1 and diffs[0].startswith('UNSUPPORTED')):
        bad += 1
    print(f.split('/')[-1], status, 'go=%s rust=%s' % (g['secs'], x['secs']))
    if 'stdout' in diffs:
        print(''.join(list(difflib.unified_diff(g['stdout'].splitlines(1), x['stdout'].splitlines(1)))[:20]))
    if 'docs' in diffs:
        for k in set(g['docs']) | set(x['docs']):
            if g['docs'].get(k) != x['docs'].get(k):
                print('  doc', k); print(''.join(list(difflib.unified_diff((g['docs'].get(k) or '').splitlines(1), (x['docs'].get(k) or '').splitlines(1)))[:20]))
    if 'requests' in diffs:
        for i, (a, b) in enumerate(zip(g['requests'], x['requests'])):
            if a != b: print('  req', i, a, '\n     ', b); break
        if len(g['requests']) != len(x['requests']): print('  nreq', len(g['requests']), len(x['requests']))
print('mismatches:', bad)
sys.exit(1 if bad else 0)
