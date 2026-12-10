import json,subprocess,sys,re,os
RUST="/home/user/tbls/rust/crates/gcpauth/target/debug/examples/analyze"
GO="/tmp/claude-0/s/471792556918/scratchpad/probes/drivers-spanner-rs/analyze"
dsns=sys.argv[1:]
env=dict(os.environ)
def run(b):
    p=subprocess.run([b]+dsns,capture_output=True,text=True,env=env,timeout=300)
    if p.returncode!=0: print(b,p.stderr[:2000])
    return json.loads(p.stdout)
g=run(GO); r=run(RUST)
norm=lambda s: re.sub(r'requestID = "1\.[0-9a-f]{16}\.','requestID = "1.RAND.',s) if s else s
ok=0;bad=0;uns=0
for a,b in zip(g,r):
    if 'unsupported' in b:
        uns+=1; print("UNSUPPORTED",a['dsn'],b['unsupported'],"| go:",(a['error'] or '')[:200]); continue
    same = norm(a['error'])==norm(b['error']) and a.get('json')==b.get('json') and a.get('json_inline')==b.get('json_inline')
    if same: ok+=1
    else:
        bad+=1; print("MISMATCH",a['dsn']); print(" go:",a['error'],(a.get('json') or '')[:300]); print(" rs:",b['error'],(b.get('json') or '')[:300])
print(f"identical={ok} mismatches={bad} unsupported={uns}")
