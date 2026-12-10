#!/usr/bin/env python3
"""Random JSON corpus for json.Unmarshal + conversion of BigQuery responses (jsoncheck)."""
import json, random, sys, base64, glob

rnd = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
N = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
P = '/tmp/claude-0/s/471792556918/scratchpad/probes/drivers-bq-rs'

seeds = {'Dataset': [], 'TableList': [], 'Table': [], 'Error': []}
for f in glob.glob(P + '/cases/*.json'):
    c = json.load(open(f))
    for r in c['scenario']['routes']:
        u = r['uri']
        try:
            b = json.loads(r['body'])
        except Exception:
            continue
        if r.get('status', 200) >= 300:
            seeds['Error'].append(b); continue
        if '/tables?' in u: seeds['TableList'].append(b)
        elif '/tables/' in u: seeds['Table'].append(b)
        else: seeds['Dataset'].append(b)
for k in seeds:
    seeds[k] = [s for s in seeds[k] if isinstance(s, (dict, list))] or [{}]

QUOTED = ['"+1"', '"-0"', '"007"', '" 1"', '"1e3"', '"18446744073709551615"', '"18446744073709551616"', '"-9223372036854775808"', '"9223372036854775808"', '"null"', '""', '"0x10"', '"١"', '"1.0"', '"-1"', '"12"', '"\\u0031\\u0032"']
SCAL = ['0', '-0', '1', '-1', '1.5', '1e2', '1E-2', '-1.0e+3', '99999999999999999999', '-9223372036854775809', '9223372036854775807', '18446744073709551615', '1e400', 'true', 'false', 'null', '""', '"x"', '"NaN"', '"Infinity"', '"-Infinity"', '[]', '{}', '[1]', '{"a":1}', '"\\u00e9\\ud83d\\ude00"', '"\\ud800"', '"<&>"', '"a\\nb"'] + QUOTED

def enc(v):
    return json.dumps(v, ensure_ascii=rnd.random() < 0.5)

def paths(v, p=()):
    yield p
    if isinstance(v, dict):
        for k, x in v.items():
            yield from paths(x, p + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from paths(x, p + (i,))

def setp(v, p, new):
    if not p: return new
    cur = v
    for k in p[:-1]: cur = cur[k]
    cur[p[-1]] = new
    return v

def raw_replace(doc, p, raw):
    # set a sentinel then substitute raw JSON text
    s = '__SENTINEL_%d__' % rnd.randrange(1 << 30)
    v = setp(json.loads(json.dumps(doc)), p, s)
    return enc(v).replace(json.dumps(s), raw, 1)

KEYS = ['description', 'Description', 'DESCRIPTION', 'labels', 'schema', 'fields', 'name', 'type', 'mode', 'id', 'view', 'query', 'tables', 'tableReference', 'tableId', 'nextPageToken', 'access', 'numRows', 'creationTime', 'totalItems', 'timestampPrecision', 'error', 'code', 'message', 'errors', 'reason', 'details', 'Errors', 'deſcription', 'ıd', 'unknown', 'externalDataConfiguration', 'bigtableOptions', 'columnFamilies', 'columns', 'qualifierEncoded', 'qualifierString', 'tableConstraints', 'foreignKeys', 'referencedTable', 'columnReferences', 'privacyPolicy', 'differentialPrivacyPolicy', 'deltaBudget', 'model', 'trainingRuns', 'dataset', 'view', 'a/b', 'a~b', '01']

def mutate(doc):
    ps = list(paths(doc))
    p = rnd.choice(ps)
    r = rnd.random()
    if r < 0.45:
        return raw_replace(doc, p, rnd.choice(SCAL))
    if r < 0.6 and p:
        # insert a member (possibly duplicate / case variant) into an object on the path
        objs = [q for q in ps if isinstance(get(doc, q), dict)]
        q = rnd.choice(objs) if objs else ()
        k = rnd.choice(KEYS + [str(x) for x in p if isinstance(x, str)])
        s = enc(get(doc, q)) if q else enc(doc)
        ins = json.dumps(k) + ':' + rnd.choice(SCAL + [enc(get(doc, p))])
        body = s[1:-1]
        new = '{' + (ins + ',' + body if body and rnd.random() < 0.5 else (body + ',' + ins if body else ins)) + '}'
        return raw_replace(doc, q, new) if q else new
    if r < 0.7:
        s = enc(doc)
        i = rnd.randrange(len(s) + 1)
        return s[:i]
    if r < 0.8:
        s = enc(doc)
        i = rnd.randrange(len(s) + 1)
        return s[:i] + rnd.choice(['x', ',', '}', ']', '"', '\\', ' ', '\x01', 'é', '0', ':', '{', '[', 'null', '\\u12', '\\q']) + s[i:]
    if r < 0.9:
        # null inside arrays of structs
        arrs = [q for q in ps if isinstance(get(doc, q), list)]
        if arrs:
            q = rnd.choice(arrs)
            items = [enc(x) for x in get(doc, q)]
            items.insert(rnd.randrange(len(items) + 1), rnd.choice(['null', '{}', '1', '"s"', '[]']))
            return raw_replace(doc, q, '[' + ','.join(items) + ']')
    return enc(doc)

def get(v, p):
    for k in p: v = v[k]
    return v

out = []
for i in range(N):
    root = rnd.choice(['Dataset', 'TableList', 'Table', 'Table', 'Error'])
    doc = json.loads(json.dumps(rnd.choice(seeds[root])))
    s = mutate(doc)
    for _ in range(rnd.choice([0, 0, 1, 2])):
        try:
            s = mutate(json.loads(s))
        except Exception:
            break
    rec = {'root': root, 'status': rnd.choice([400, 403, 404, 500, 503]) if root == 'Error' else 200}
    b = bytearray(s.encode('utf-8', 'surrogatepass'))
    if rnd.random() < 0.03 and b:
        b[rnd.randrange(len(b))] = rnd.choice([0x80, 0xff, 0xc3, 0xe2])
    rec['doc_b64'] = base64.b64encode(bytes(b)).decode()
    out.append(json.dumps(rec))
print('\n'.join(out))
