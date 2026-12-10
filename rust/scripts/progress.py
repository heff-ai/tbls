#!/usr/bin/env python3
"""Functional progress of the Rust port: runs every recorded case (rust/app-cases/*.toml) against
the front door with RUST_ANYTHING_FALLBACK_LOG set, in a fresh copy of rust/app-cases/files, and
sorts each case into:
  rust-success  answered in Rust with the command's normal result: exit code 0, or the report
                `tbls lint` (exit 1, "N detected") and `tbls diff` (exit 1, "diff '...'") give
                when they find something
  rust-error    answered in Rust with an error (an error path reproduced in Rust)
  fallback      handed to the Go original
Correctness is `rust-anything app replay`'s job; this only says who answered.
Usage: python3 rust/scripts/progress.py [path/to/front-door-binary] [--json out.json]
"""
import collections, glob, json, os, re, shutil, subprocess, sys, tempfile, tomllib

root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
argv_in = sys.argv[1:]
out_json = None
if '--json' in argv_in:
    i = argv_in.index('--json')
    out_json = argv_in[i + 1]
    del argv_in[i:i + 2]
if argv_in:
    binary = os.path.abspath(argv_in[0])
else:
    # The newest front-door build: `app replay`/`app wire` build debug, `cargo build --release` release.
    builds = [os.path.join(root, 'rust/app/target', p, 'tbls') for p in ('debug', 'release')]
    binary = max((b for b in builds if os.path.exists(b)), key=os.path.getmtime)
print(f'front door: {os.path.relpath(binary, root)}')
cases_dir = os.path.join(root, 'rust/app-cases')
rows = []
with tempfile.TemporaryDirectory() as tmp:
    for f in sorted(glob.glob(os.path.join(cases_dir, '*.toml'))):
        name = os.path.basename(f)[:-5]
        case = tomllib.load(open(f, 'rb'))
        argv = case.get('args', [])
        work = os.path.join(tmp, name)
        shutil.copytree(os.path.join(cases_dir, 'files'), work)
        log = os.path.join(tmp, name + '.fallback')
        env = dict(os.environ)
        env.update(case.get('env', {}).get('add', {}))
        env['RUST_ANYTHING_FALLBACK_LOG'] = log
        try:
            run = subprocess.run([binary] + argv, cwd=work, env=env, capture_output=True,
                                 stdin=subprocess.DEVNULL, timeout=180)
            code, stdout = run.returncode, run.stdout
        except subprocess.TimeoutExpired:
            code, stdout = None, b''
        fell_back = os.path.exists(log) and os.path.getsize(log) > 0
        command = argv[0] if argv and not argv[0].startswith('-') else '(root)'
        report = code == 1 and (
            (command == 'lint' and re.search(rb'\d+ detected(\x1b\[0m)?\n$', stdout) is not None)
            or (command == 'diff' and stdout.startswith(b"diff '")))
        kind = 'fallback' if fell_back else ('rust-success' if code == 0 or report else 'rust-error')
        origin = name.split('-')[0] if name.split('-')[0] in ('trap', 'example') else 'input'
        rows.append({'case': name, 'command': command, 'origin': origin, 'kind': kind, 'code': code})
        shutil.rmtree(work)

total = collections.Counter(r['kind'] for r in rows)
n = len(rows)
print(f"{n} cases: rust-success {total['rust-success']} ({100*total['rust-success']/n:.1f}%), "
      f"rust-error {total['rust-error']} ({100*total['rust-error']/n:.1f}%), "
      f"fallback {total['fallback']} ({100*total['fallback']/n:.1f}%)")
for label, key in (('by command', 'command'), ('by origin', 'origin')):
    print(f"\n{label}: rust-success / rust-error / fallback")
    groups = collections.defaultdict(collections.Counter)
    for r in rows:
        groups[r[key]][r['kind']] += 1
    for g in sorted(groups):
        c = groups[g]
        print(f"  {g:12} {c['rust-success']:4} {c['rust-error']:4} {c['fallback']:4}")
print('\nrust-success cases:', ', '.join(r['case'] for r in rows if r['kind'] == 'rust-success'))
if out_json:
    json.dump(rows, open(out_json, 'w'), indent=1)
