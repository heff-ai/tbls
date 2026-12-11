# Generates the YAML documents of tests/fixtures/ghyaml_corpus.jsonl (seed 1): hand-written
# gh configuration shapes and random fragments; run them through ghyaml_probe.go.txt
# (`{"kind":"yaml","data":...}` lines; also `{"kind":"ts",...}` for github.Timestamp).
import json, random, sys
random.seed(int(sys.argv[1]) if len(sys.argv)>1 else 1)
hand = [
 "", "\n", "# c\n", "---\n", "---\na: 1\n", "a: 1\n---\nb: 2\n", "a: 1\n...\n", "- a\n- b\n", "[]\n", "{}\n", "{a: 1, b: [x, y]}\n",
 "github.com:\n    oauth_token: gho_x\n    user: u\n    git_protocol: https\n",
 "github.com:\n  users:\n    - a\n    - b\n  oauth_token: t\n",
 "base: &b\n  oauth_token: tok\ngithub.com: *b\n",
 "github.com:\n  <<: *missing\n",
 "github.com:\n  oauth_token: *a\n",
 "x: &a v\ngithub.com:\n  oauth_token: *a\n",
 "github.com:\n  oauth_token: ~\n", "github.com:\n  oauth_token: null\n", "github.com:\n  oauth_token:\n",
 "github.com:\n  oauth_token: !!str 123\n", "github.com:\n  oauth_token: !custom v\n",
 "github.com:\n  oauth_token: |\n    line1\n    line2\n", "github.com:\n  oauth_token: >-\n    a\n    b\n",
 "github.com:\n  oauth_token: \"a\\tb\\u00e9\"\n", "github.com:\n  oauth_token: 'it''s'\n",
 "github.com:\n  oauth_token: a\n  oauth_token: b\n", "github.com: {oauth_token: f}\n",
 "github.com:\n\toauth_token: t\n", "github.com:\n  oauth_token: t\r\n", "\ufeffgithub.com:\n  oauth_token: t\n",
 "github.com:\n  oauth_token: [a, b]\n", "github.com:\n  oauth_token: {k: v}\n", "? [a]\n: b\n", "? complex\n: v\n",
 "a: b: c\n", "a: 'x\n", "a:\n    b: 1\n  c: 2\n", "  a: 1\nb: 2\n", "%YAML 1.1\n---\na: 1\n", "%YAML 2.0\n---\na: 1\n",
 "%TAG !e! tag:example.com,2000:\n---\na: !e!x 1\n", "a: *b\nb: &b 1\n", "a: &x [1, *x]\n", "&r\nself: *r\n",
 "h:\n- 1\n- 2\n", "h:\n  - oauth_token: x\n", "hosts:\n  github.com:\n    oauth_token: t\n",
 "a: 1\n--- \nb: [\n", "a: 1\n---\n- : :\n", "é: 1\n", "a: é\n", "\"quoted key\": 1\n", "a: \"x\n  y\"\n",
 "a: !!binary aGVsbG8=\n", "a: 0x1F\n", "<<: {x: 1}\n", "a: @x\n", "a: `x\n", "- a\nb: 1\n", "a:\n- b\n- c\nd: e\n",
]
frags = ["github.com:", "  oauth_token: t", "  user: u", "- x", "  - y", "&a", "*a", "!!str", "|", ">", "  ", "\t", "#c", "'q'", "\"d\"", "{", "}", "[", "]", ",", ":", "? k", "---", "...", "ghe.io:", "    oauth_token: e", "~", "null", "\\", "%"]
out = [{"kind": "yaml", "data": h} for h in hand]
for _ in range(1500):
    lines = []
    for _ in range(random.randint(1, 6)):
        k = random.randint(1, 3)
        lines.append(" ".join(random.choice(frags) for _ in range(k)) if random.random() < 0.5 else "".join(random.choice(frags) for _ in range(k)))
    out.append({"kind": "yaml", "data": "\n".join(lines) + ("\n" if random.random() < 0.8 else "")})
for d in out:
    print(json.dumps(d, ensure_ascii=False))
