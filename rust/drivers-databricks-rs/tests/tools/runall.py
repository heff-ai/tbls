#!/usr/bin/env python3
import json, subprocess, sys, os
cases = json.load(open('cases.json'))
only = sys.argv[1:] 
res = []
for c in cases:
    if only and c['name'] not in only: continue
    ef = f"out/m_{c['name']}.env.json"; os.makedirs('out', exist_ok=True)
    json.dump(c['env'], open(ef,'w'))
    p = subprocess.run(['python3','run.py',c['scenario'],c['dsn'],ef,f"out/m_{c['name']}"], capture_output=True, text=True)
    try: r = json.loads(p.stdout.strip().splitlines()[-1])
    except Exception: r = {"crash": p.stdout[-500:] + p.stderr[-2000:]}
    r['name'] = c['name']; res.append(r)
    print(json.dumps(r)[:600], flush=True)
