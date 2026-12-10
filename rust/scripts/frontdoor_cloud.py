#!/usr/bin/env python3
"""Shared driver for the front-door harnesses of the scripted cloud drivers (Snowflake,
Databricks, MongoDB topologies, DynamoDB endpoints): Go `./tbls` vs the Rust front door over
the command matrix of frontdoor_matrix.py, one fresh scripted server per command.

A harness builds a list of `Case(label, steps, files, env, hook, norm, timeout)`; `hook` is a
frontdoor_matrix step hook (`hook(step, env) -> done()`, `done()` returns the requests the
servers saw, compared like stdout). `run(cases, argv)` runs them (`-j N` in parallel, an
optional results path) and prints one line per case and the totals.

`core(steps)` keeps the commands every scenario is proved on: doc (with its SVG ER images),
out -t json/yaml/md/dot/plantuml/mermaid/config/xlsx, lint (DSN and config), diff and ls.
The full matrix adds PNG renders, `doc -f`, mermaid docs, coverage and config variants.
"""
import difflib, json, os, socket, sys
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import frontdoor_matrix as fm  # noqa: E402

Case = namedtuple('Case', 'label steps files env hook norm timeout')

CORE = ('out-json', 'out-yaml', 'out-md', 'out-dot', 'out-plantuml', 'out-mermaid', 'out-config',
        'out-xlsx', 'doc', 'diff-own-doc', 'lint-cfg', 'lint-dsn', 'ls')


def core(steps):
    return [s for s in steps if s[0] in CORE]


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(cases, argv, go_reruns=None):
    """`go_reruns`: {label: K} for sources whose Go output is random (Go's map order): the Go
    sequence runs up to K more times while a step differs, and a step counts as identical
    when the Rust result equals any Go run's (Rust gives one of the outputs Go produces)."""
    go_reruns = go_reruns or {}
    jobs = int(argv[argv.index('-j') + 1]) if '-j' in argv else 2
    only = argv[argv.index('--only') + 1].split(',') if '--only' in argv else None
    res_path = argv[0] if argv and not argv[0].startswith('-') else None
    if only:
        cases = [c for c in cases if c.label in only]

    def one(c):
        g = fm.run_seq(fm.GO, c.steps, c.files, c.env, c.norm, c.hook, timeout=c.timeout)
        r = fm.run_seq(fm.RUST, c.steps, c.files, c.env, c.norm, c.hook, timeout=c.timeout)
        for _ in range(go_reruns.get(c.label, 0)):
            bad = [st for st in g if fm.compare(g[st], r[st])[0] == 'mismatch']
            if not bad:
                break
            g2 = fm.run_seq(fm.GO, c.steps, c.files, c.env, c.norm, c.hook, timeout=c.timeout)
            for st in bad:
                if fm.compare(g2[st], r[st])[0] == 'identical':
                    g[st] = g2[st]
        return c.label, g, r

    rows, total = [], {'identical': 0, 'declined': 0, 'mismatch': 0}
    with ThreadPoolExecutor(jobs) as ex:
        for label, g, r in ex.map(one, cases):
            t = fm.report(label, g, r, rows)
            for step in g:  # frontdoor_matrix prints no diff of the servers' records
                if not r[step]['declined'] and g[step]['extra'] != r[step]['extra']:
                    a = json.dumps(g[step]['extra'], indent=1).splitlines(True)
                    b = json.dumps(r[step]['extra'], indent=1).splitlines(True)
                    print(''.join(list(difflib.unified_diff(a, b, 'go', 'rust'))[:40]))
            print('%-48s %s' % (label, t), flush=True)
            for k in t:
                total[k] += t[k]
    print('TOTAL cases=%d steps=%d %s' % (len(cases), sum(total.values()), total))
    if res_path:
        json.dump(rows, open(res_path, 'w'), indent=1)
    return 1 if total['mismatch'] else 0
