#!/usr/bin/env python3
"""Mutated go-github response bodies for jsoncheck (tests/fixtures/json_corpus.jsonl).

usage: gen_corpus.py <seed> <n> > corpus.jsonl
"""
import json, os, random, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_cases as g  # noqa: E402  (realistic bodies)

seed, n = int(sys.argv[1]), int(sys.argv[2])
rnd = random.Random(seed)

BASES = {
    'Repository': [json.loads(g.repo()), {"default_branch": "main"}],
    'Branch': [json.loads(g.branch())],
    'Tree': [json.loads(g.tree(g.ROOT_ENTRIES))],
    'Blob': [json.loads(g.blob(g.SMALL)), json.loads(g.blob('x', encoding=''))],
    'ErrorResponse': [
        {"message": "Validation Failed", "errors": [{"resource": "Issue", "field": "title", "code": "missing_field"}, "s", None],
         "documentation_url": "https://docs.github.com/rest"},
        {"message": "blocked", "block": {"reason": "tos", "created_at": "2016-03-17T15:39:46Z"}},
        {"message": "x", "documentation_url": "y/secondary-rate-limits"},
    ],
}

VALUES = [1, -1, 0, 1.5, 2e3, '1e999', '-1e999', '99999999999999999999', '-9223372036854775809',
          '9223372036854775807', True, False, None, "s", "", [], {}, [1, "a"], {"a": 1}, {"sha": 7},
          "2020-01-01T00:00:00Z", "2020-1-1T0:0:0Z", "2020-01-01T00:00:00.123+09:00",
          "2020-01-01T00:00:00,5Z", "20200101", "2020-01-01T25:00:00Z", "2020-02-30T00:00:00Z",
          1300000000, 32503680000000, "<&>", " ", "é", "\x01", [None], [{"code": 1}],
          [{"Code": "c", "RESOURCE": "r"}], ["only"], {"reason": 1}, {"created_at": None}]


def paths(v, p=()):
    yield p
    if isinstance(v, dict):
        for k, x in v.items():
            yield from paths(x, p + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from paths(x, p + (i,))


def get(v, p):
    for k in p:
        v = v[k]
    return v


def put(v, p, x):
    if not p:
        return x
    get(v, p[:-1])[p[-1]] = x
    return v


def enc(v):
    """JSON text where string values like '1e999' become raw literals."""
    s = json.dumps(v, ensure_ascii=rnd.random() < 0.5)
    for lit in ('1e999', '-1e999', '99999999999999999999', '-9223372036854775809', '9223372036854775807'):
        s = s.replace('"%s"' % lit, lit)
    return s


def mutate(doc):
    v = json.loads(json.dumps(doc))
    k = rnd.random()
    ps = list(paths(v))
    if k < 0.55:
        for _ in range(rnd.choice([1, 1, 2, 3])):
            ps = list(paths(v))
            p = rnd.choice(ps)
            v = put(v, p, json.loads(json.dumps(rnd.choice(VALUES))))
        return enc(v)
    if k < 0.65:  # key case / unknown key
        objs = [p for p in ps if isinstance(get(v, p), dict) and get(v, p)]
        if objs:
            o = get(v, rnd.choice(objs))
            key = rnd.choice(list(o))
            nk = rnd.choice([key.upper(), key.title(), 'x' + key, key.replace('_', '')])
            o[nk] = o.pop(key)
        return enc(v)
    if k < 0.75:  # duplicate key with another value
        s = enc(v)
        objs = [p for p in ps if isinstance(get(v, p), dict) and get(v, p)]
        if objs and s.endswith('}'):
            key = rnd.choice(list(get(v, rnd.choice(objs))))
            s = s[:-1] + (', ' if len(s) > 2 else '') + json.dumps(key) + ': ' + enc(rnd.choice(VALUES)) + '}'
        return s
    if k < 0.85:  # truncation / garbage (syntax)
        s = enc(v)
        i = rnd.randrange(0, len(s) + 1)
        return s[:i] + rnd.choice(['', '', 'x', ']', '}', ',', '"', '\\', ' trailing'])
    return rnd.choice(['null', '[]', '"x"', '1', '', '  ', '{} junk', 'true', '[{}]', '{"a":}'])


out = []
roots = list(BASES)
for i in range(n):
    root = rnd.choice(roots)
    doc = rnd.choice(BASES[root])
    out.append({'root': root, 'doc': mutate(doc) if i >= len(roots) else json.dumps(doc)})
for x in out:
    print(json.dumps(x))
