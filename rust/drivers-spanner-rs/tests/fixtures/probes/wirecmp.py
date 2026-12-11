# Compare two proxy logs (Go vs Rust): same calls, same metadata (request id rand part
# normalized), same request bytes (session ids normalized), same responses.
# ADR-019: `x-goog-api-client` (client usage metrics) is left out of Go's metadata (the first
# log) only; the port does not send it.
import json,sys,re,base64
def load(p):
    return [json.loads(l) for l in open(p)]
ADR019_DROPPED={'x-goog-api-client'}
def norm_md(md, go=False):
    out={}
    for k,v in md.items():
        if go and k in ADR019_DROPPED: continue
        v=[re.sub(r'^1\.[0-9a-f]{16}\.','1.RAND.',x) for x in v]
        v=[re.sub(r'sessions%2F\d+','sessions%2FN',x) for x in v]
        out[k]=v
    return out
def norm_req(b):
    raw=base64.b64decode(b)
    return re.sub(rb'/sessions/\d+',b'/sessions/N',raw)
g=load(sys.argv[1]); r=load(sys.argv[2])
bad=0
if len(g)!=len(r): print("call count",len(g),len(r)); bad+=1
for i,(a,b) in enumerate(zip(g,r)):
    for k in ['method','code','message','has_deadline']:
        if a.get(k)!=b.get(k): print(i,k,a.get(k),b.get(k)); bad+=1
    ma,mb=norm_md(a['md'],True),norm_md(b['md'])
    if ma!=mb:
        bad+=1
        for k in sorted(set(ma)|set(mb)):
            if ma.get(k)!=mb.get(k): print(i,"md",k,ma.get(k),mb.get(k))
    ra=[norm_req(x) for x in a['requests']]; rb=[norm_req(x) for x in b['requests']]
    if ra!=rb: print(i,"request bytes differ"); bad+=1
print(f"calls={len(g)} mismatches={bad}")
