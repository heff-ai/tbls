#!/usr/bin/env python3
"""Front-door proof for Spanner: Go `./tbls` vs `rust/app/target/debug/tbls` on the Cloud
Spanner emulator, for every DSN of ../emulator/dsns.txt (plus `span://` and config variants),
over the command matrix of rust/scripts/frontdoor_matrix.py.

usage: run.py <emulator gRPC host:port> [results.json] [-j N]
(start the emulator and run ../emulator/setup.py first; see the crate README)
"""
import json, os, re, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '../../../../scripts'))
import frontdoor_matrix as fm  # noqa: E402

REQ_ID = re.compile(r'requestID = "1\.[0-9a-f]{16}\.')


def norm(s):
    # randIDForProcess: 16 random hex digits per process (crypto/rand), as in Go.
    return REQ_ID.sub('requestID = "1.<rand>.', s)


def sources():
    dsns = [l.strip() for l in open(os.path.join(HERE, '../emulator/dsns.txt')) if l.strip()]
    out = []
    for d in dsns:
        big = d.endswith('/big')
        other = 'spanner://test-project/test-instance/rel' if d.endswith('/main') else \
            'spanner://test-project/test-instance/main'
        out.append((d, fm.matrix(d, other=other, images=not big)))
    # config-file variants: dsn: in .tbls.yml with table comments/relations/labels for `main`
    extra = ('comments:\n  - table: Singers\n    tableComment: singers table\n'
             '    columnComments:\n      SingerId: singer id\n    labels: [music]\n'
             'relations:\n  - table: Songs\n    columns: [SongName]\n'
             '    parentTable: Singers\n    parentColumns: [FirstName]\n    def: virtual\n')
    for d in ('spanner://test-project/test-instance/main', 'span://test-project/test-instance/main',
              'spanner://test-project/test-instance/main?creds={{W}}/missing.json'):
        steps, files = fm.matrix(d, other='spanner://test-project/test-instance/types', cfg=extra)
        files['.tbls.yml'] = files['cfg.yml']
        steps = steps + [('default-cfg-out', ['out', '-t', 'yaml']), ('default-cfg-lint', ['lint']),
                         ('default-cfg-ls', ['ls'])]
        out.append(('cfg:' + d, (steps, files)))
    return out


def main():
    host = sys.argv[1]
    res_path = sys.argv[2] if len(sys.argv) > 2 and not sys.argv[2].startswith('-') else None
    jobs = int(sys.argv[sys.argv.index('-j') + 1]) if '-j' in sys.argv else 2
    env = {'SPANNER_EMULATOR_HOST': host}

    def one(src):
        label, (steps, files) = src
        g = fm.run_seq(fm.GO, steps, files, env, norm)
        r = fm.run_seq(fm.RUST, steps, files, env, norm)
        return label, g, r

    rows, total = [], {'identical': 0, 'declined': 0, 'mismatch': 0}
    with ThreadPoolExecutor(jobs) as ex:
        for label, g, r in ex.map(one, sources()):
            t = fm.report(label, g, r, rows)
            print('%-70s %s' % (label, t), flush=True)
            for k in t:
                total[k] += t[k]
    print('TOTAL', total)
    if res_path:
        json.dump(rows, open(res_path, 'w'), indent=1)
    sys.exit(1 if total['mismatch'] else 0)


if __name__ == '__main__':
    main()
