#!/usr/bin/env python3
"""Random base64-ish strings for b64check (tests/fixtures/b64_corpus.jsonl).
usage: gen_b64.py <seed> <n>"""
import base64, json, random, sys

rnd = random.Random(int(sys.argv[1]))
A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
for _ in range(int(sys.argv[2])):
    k = rnd.random()
    if k < 0.4:
        raw = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 40)))
        s = base64.b64encode(raw).decode()
        s = list(s)
        for _ in range(rnd.randrange(0, 3)):
            i = rnd.randrange(0, len(s) + 1)
            s.insert(i, rnd.choice(['\n', '\r', '\r\n', '=', '!', ' ', 'A', '==']))
        s = ''.join(s)
    else:
        s = ''.join(rnd.choice(A + '=\n\r') for _ in range(rnd.randrange(0, 24)))
    print(json.dumps({'s': s}))
