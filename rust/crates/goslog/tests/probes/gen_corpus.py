#!/usr/bin/env python3
"""gen_corpus.py SEED N > corpus.jsonl: inputs for slogprobe.go.txt (internallog HTTPRequest /
HTTPResponse lines): JSON bodies and their mutations, form bodies, random bytes, odd strings in
messages, URLs, header names and values."""
import base64, json, random, sys

rnd = random.Random(int(sys.argv[1]))
N = int(sys.argv[2])

ATOMS = ['0', '-0', '1', '-1.5', '1e21', '1E+21', '1e-7', '0.000001', '123456789012345678901',
         '1e400', '-1e400', '1e-400', '3599', '2.5e-300', '0.1', '1.0', '9007199254740993',
         'true', 'false', 'null', '"a"', '""', '"<>&"', '"\\u2028\\u2029"', '"\\b\\f\\n\\r\\t"',
         '"\\u0000\\u001f\\u007f"', '"\\ud800"', '"\\ud83d\\ude00"', '"é日本"', '"\\/"',
         '"x\\"y\\\\z"', '" "']
RAW_STR = [b'"\xff"', b'"\xe2\x80"', b'"\xc3"', b'"\xed\xa0\x80"', b'"\xf0\x9f\x98\x80"']


def value(d):
    r = rnd.random()
    if d > 3 or r < 0.4:
        if rnd.random() < 0.1:
            return rnd.choice(RAW_STR)
        return rnd.choice(ATOMS).encode()
    if r < 0.7:
        n = rnd.randint(0, 4)
        parts = []
        for _ in range(n):
            k = rnd.choice(['a', 'b', 'A', 'é', '', 'z', 'a', '<', 'key with space', '\\u2028', '\\n'])
            parts.append(b'"' + k.encode() + b'":' + value(d + 1))
        return b'{' + b','.join(parts) + b'}'
    return b'[' + b','.join(value(d + 1) for _ in range(rnd.randint(0, 4))) + b']'


def ws(b):
    out = bytearray()
    for c in b:
        out.append(c)
        if rnd.random() < 0.05:
            out += rnd.choice([b' ', b'\n', b'\t', b'\r\n'])
    return bytes(out)


def body():
    r = rnd.random()
    if r < 0.5:
        b = value(0)
        if rnd.random() < 0.3:
            b = ws(b)
        if rnd.random() < 0.15 and b:
            i = rnd.randrange(len(b))
            b = b[:i] + bytes([rnd.randrange(256)]) + b[i + 1:]
        if rnd.random() < 0.05:
            b = b[:rnd.randrange(len(b) + 1)]
        if rnd.random() < 0.05:
            b = b + rnd.choice([b' x', b'{}', b' ', b'\n'])
        return b
    if r < 0.7:
        return b'grant_type=refresh_token&refresh_token=r%2Ft&client_id=' + rnd.choice([b'x', b'<&>', b'\xff'])
    if r < 0.85:
        return bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 12)))
    if r < 0.9:
        return b''
    return rnd.choice([b' ', b'  {"a": 1} ', b'"x" ', b'[1]x', b'{"a":1}}', b'\xef\xbb\xbf{}'])


def text():
    return rnd.choice(['api request', '3LO token response', 'm"< \x01\x7f', 'é \t\n\r',
                       ' x', '\x00', 'tab\there', 'emoji \U0001F600', 'a\\b'])


def hdr():
    if rnd.random() < 0.2:
        return []
    k = rnd.choice(['Content-Type', 'X-Goog-Api-Client', 'K', 'Weird <&>', 'é', 'x '])
    return [[k, v] for v in rnd.choice([['v'], ['a', 'b'], ['', ''], ['v<\x01 \x7f'], ['日本']])]


for i in range(N):
    p = body()
    c = {'kind': rnd.choice(['req', 'resp']), 'msg': text(), 'headers': hdr(),
         'payload': None if rnd.random() < 0.05 else base64.b64encode(p).decode()}
    if c['kind'] == 'req':
        c['method'] = rnd.choice(['GET', 'POST'])
        c['url'] = rnd.choice(['https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d?alt=json&prettyPrint=false',
                               'http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token?scopes=a%2Cb',
                               'https://x/a%20b/%E6%97%A5?q=%3C%3E', 'https://h/p?x=<>&y=é'])
    else:
        c['status'] = rnd.choice([200, 204, 400, 500])
    print(json.dumps(c))
