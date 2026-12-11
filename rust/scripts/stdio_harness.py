#!/usr/bin/env python3
"""stdout/stderr write failures: Go `./tbls` vs the Rust front door.

Runs every command and output path of tbls with stdout and/or stderr on a broken destination and
compares what each binary does: how it ends (exit code, or the signal that killed it), what
reaches the streams that still work, and the files the command writes.

Stream modes (`MODES`):
  cap        a pipe drained to EOF (the normal case)
  full       /dev/full: every write fails with ENOSPC
  epipe      a pipe whose read end is closed before the start (EPIPE; Go dies of SIGPIPE on fd 1/2)
  epipe-ign  the same, started with SIGPIPE ignored (Go still dies: os.sigpipe resets it)
  ebadf      /dev/null opened read-only: every write fails with EBADF
  closed     the descriptor is closed at exec (Go's and Rust's runtimes put /dev/null there)
  early:K    a 4 KiB pipe whose reader takes K bytes and closes it; compared only when the
             output exceeds K plus the pipe buffer, where the outcome does not depend on timing
  fsize:N    a regular file, with RLIMIT_FSIZE at N bytes (partial write, then EFBIG; the limit
             holds for every file the command writes)
  nonblock   a 4 KiB pipe in O_NONBLOCK mode whose reader starts late (EAGAIN; Go waits)
  merged     stdout and stderr on one pipe (the order of the two streams)

Usage: stdio_harness.py [--only SUBSTR] [--modes m1,m2] [--go PATH] [--rust PATH] [-v]
Run from anywhere; it works in a scratch copy of rust/app-cases/files (TMPDIR or --scratch)
and deletes it at the end. A Rust run that fell back to the original counts as declined.
"""
import argparse, concurrent.futures, fcntl, hashlib, os, re, resource, shutil, signal, subprocess, sys
import tempfile, threading, time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')
FILES = os.path.join(REPO, 'rust/app-cases/files')
F_SETPIPE_SZ = 1031
PIPE = 4096

DSN = 'sq://testdata/testdb.sqlite3'
CFG = ['-c', 'testdata/test_tbls.yml']
JSON = 'json://testdata/json_output_schema.golden'

EXT = '''#!/bin/sh
printf 'ext-out %s\\n' "$*"
printf 'ext-err\\n' >&2
[ -n "$TBLS_SCHEMA" ] && head -c 200 "$TBLS_SCHEMA" | tr -d '\\n'
printf '\\n'
grep -E '^Sig(Blk|Ign)' /proc/self/status 2>/dev/null
exit 3
'''
BIG = '''#!/bin/sh
i=0
while [ $i -lt 2000 ]; do echo "line $i of the external subcommand"; i=$((i+1)); done
'''


def cases():
    """(name, args) for every command and output path."""
    c = []
    add = lambda name, *a: c.append((name, list(a)))
    # cobra: root, help, usage, flag errors, version, completion
    add('root', )
    add('root-help', '--help')
    add('root-h', '-h')
    add('help', 'help')
    add('help-out', 'help', 'out')
    add('out-help', 'out', '--help')
    add('root-badflag', '--bogus')
    add('root-unknown', 'nosuchcommand')
    add('out-badflag', 'out', '--bogus')
    add('out-badvalue', 'ls', '--distance', 'x')
    add('completion-noarg', 'completion')
    add('completion-badarg', 'completion', 'tcsh')
    add('version', 'version')
    for sh in ('bash', 'zsh', 'fish', 'powershell'):
        add('completion-' + sh, 'completion', sh)
    add('completion-bash-o', 'completion', 'bash', '-o', '{out}/c.bash')
    add('completion-bash-o-bad', 'completion', 'bash', '-o', '{out}/nodir/c.bash')
    add('complete-root', '__complete', '')
    add('complete-out-t', '__complete', 'out', '-t', '')
    add('complete-flags', '__complete', 'out', '--')
    add('complete-noresult', '__completeNoDesc', 'zz')
    # commands
    add('when-false', 'out', '--when', 'false', DSN)
    add('ls', 'ls', '--dsn', DSN, *CFG)
    add('ls-long', 'ls', '--dsn', DSN, *CFG, '-l')
    add('ls-pattern', 'ls', '--dsn', DSN, *CFG, 'post*')
    add('ls-notfound', 'ls', '--dsn', DSN, *CFG, 'zzz')
    add('ls-json', 'ls', '--dsn', JSON)
    add('coverage', 'coverage', DSN, *CFG)
    add('coverage-json', 'coverage', '-t', 'json', DSN, *CFG)
    for t in ('json', 'yaml', 'config', 'md', 'dot', 'plantuml', 'mermaid', 'svg'):
        add('out-' + t, 'out', '-t', t, DSN, *CFG)
        add('out-%s-o' % t, 'out', '-t', t, DSN, *CFG, '-o', '{out}/out.' + t)
    add('out-xlsx-o', 'out', '-t', 'xlsx', DSN, *CFG, '-o', '{out}/out.xlsx')
    add('out-png-o', 'out', '-t', 'png', DSN, *CFG, '-o', '{out}/out.png')
    add('out-json-big', 'out', '-t', 'json', JSON)
    add('out-md-table', 'out', '-t', 'md', DSN, *CFG, '--table', 'posts')
    add('out-badformat', 'out', '-t', 'nope', DSN)
    add('out-o-nodir', 'out', '-t', 'json', DSN, '-o', '{out}/nodir/x.json')
    add('out-baddsn', 'out', 'sq://nonexistent/x.sqlite3')
    add('out-toomany', 'out', DSN, 'x')
    add('doc', 'doc', DSN, *CFG, '{out}/doc')
    add('doc-without-er', 'doc', DSN, *CFG, '--without-er', '{out}/doc')
    add('doc-mermaid', 'doc', '-t', 'mermaid', DSN, *CFG, '{out}/doc')
    add('doc-exists', 'doc', '-t', 'mermaid', DSN, *CFG, 'sample/sqlite')
    add('lint-fail', 'lint', DSN, *CFG)
    add('lint-pass', 'lint', DSN)
    add('diff-none', 'diff', DSN, *CFG, 'sample/sqlite')
    add('diff-some', 'diff', DSN, 'sample/sqlite')
    add('diff-missing', 'diff', DSN, '{out}/missing')
    # external subcommands (tbls-<name> on PATH)
    add('ext', 'ext', 'a', 'b')
    add('ext-dsn', '--dsn', JSON, 'ext', 'x')
    add('ext-warn', '--dsn', 'sq://nonexistent/x.sqlite3', 'ext', 'y')
    add('ext-big', 'big')
    return c


IMAGE_STDOUT = {'out-svg'}

MODES = ['cap', 'full', 'epipe', 'epipe-ign', 'ebadf', 'closed', 'early:0', 'early:100',
         'fsize:0', 'fsize:100', 'fsize:5000', 'nonblock', 'merged']


def combos(modes):
    """(stdout mode, stderr mode) pairs: each mode on one stream with the other captured, and
    both streams broken the same way."""
    out = []
    for m in modes:
        if m == 'merged':
            out.append(('merged', 'merged'))
            continue
        out.append((m, 'cap'))
        if m != 'cap':
            out.append(('cap', m))
            if not m.startswith('early') and m != 'nonblock':
                out.append((m, m))
    return out


class Stream:
    """One end the child writes to, and how to collect what reached it."""

    def __init__(self, mode, tmp, name):
        self.mode, self.fd, self.data, self.thread, self.path = mode, None, b'', None, None
        self.child_close = False
        if mode in ('cap', 'early', 'nonblock') or mode.startswith('early:'):
            r, w = os.pipe()
            if mode != 'cap':
                fcntl.fcntl(w, F_SETPIPE_SZ, PIPE)
            if mode == 'nonblock':
                fl = fcntl.fcntl(w, fcntl.F_GETFL)
                fcntl.fcntl(w, fcntl.F_SETFL, fl | os.O_NONBLOCK)
            limit = int(mode.split(':')[1]) if mode.startswith('early:') else None
            late = mode == 'nonblock'
            self.fd = w
            self.thread = threading.Thread(target=self._drain, args=(r, limit, late))
        elif mode == 'full':
            self.fd = os.open('/dev/full', os.O_WRONLY)
        elif mode in ('epipe', 'epipe-ign'):
            r, w = os.pipe()
            os.close(r)
            self.fd = w
        elif mode == 'ebadf':
            self.fd = os.open('/dev/null', os.O_RDONLY)
        elif mode == 'closed':
            self.fd = os.open('/dev/null', os.O_WRONLY)
            self.child_close = True
        elif mode.startswith('fsize:'):
            self.path = os.path.join(tmp, name)
            self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        else:
            raise ValueError(mode)

    def _drain(self, r, limit, late):
        if late:
            time.sleep(0.4)
        chunks, n = [], 0
        while limit is None or n < limit:
            want = 65536 if limit is None else min(65536, limit - n)
            if want == 0:
                break
            b = os.read(r, want)
            if not b:
                break
            chunks.append(b)
            n += len(b)
        os.close(r)
        self.data = b''.join(chunks)

    def start(self):
        if self.thread:
            self.thread.start()

    def finish(self):
        if self.thread:
            self.thread.join()
        if self.path:
            with open(self.path, 'rb') as f:
                self.data = f.read()


def tree(d):
    out = {}
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, d)
            if f.endswith(('.svg', '.png', '.jpg')):
                out[rel] = 'image'  # ADR-013: graphviz-pure images differ by design
            elif f.endswith('.xlsx'):
                out[rel] = 'xlsx %d' % (os.path.getsize(p) > 0)  # ADR-015
            else:
                with open(p, 'rb') as fh:
                    out[rel] = hashlib.sha256(fh.read()).hexdigest()[:16]
    return out


GOCACHE = None  # a TMPDIR holding go-graphviz's wazero cache (see main)


def run(binary, args, omode, emode, work, outdir, env):
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir)
    tmp = tempfile.mkdtemp(dir=os.path.dirname(outdir))
    if omode == 'merged':
        so = Stream('cap', tmp, 'stdout')
        se = None
    else:
        so = Stream(omode, tmp, 'stdout')
        se = Stream(emode, tmp, 'stderr')
    efd = so.fd if se is None else se.fd
    fsize = [int(m.split(':')[1]) for m in (omode, emode) if m.startswith('fsize:')]
    close = [fd for fd, s in ((1, so), (2, se)) if s is not None and s.child_close]

    def pre():
        if fsize:
            resource.setrlimit(resource.RLIMIT_FSIZE, (min(fsize), min(fsize)))
        if 'epipe-ign' in (omode, emode):
            signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        for fd in close:
            os.close(fd)

    argv = [binary] + [a.replace('{out}', outdir) for a in args]
    log = os.path.join(tmp, 'fallback.log')
    tmpdir = os.path.join(tmp, 'tmpdir')
    if GOCACHE:
        # Go's go-graphviz compiles its WASM into TMPDIR/go-graphviz at init and panics when
        # that write fails (past RLIMIT_FSIZE): start from a warm cache (hard links), as a
        # machine that ran tbls before has.
        shutil.copytree(GOCACHE, tmpdir, copy_function=os.link)
    else:
        os.makedirs(tmpdir)
    e = dict(env, RUST_ANYTHING_FALLBACK_LOG=log, TMPDIR=tmpdir)
    so.start()
    if se:
        se.start()
    p = subprocess.Popen(argv, cwd=work, env=e, stdin=subprocess.DEVNULL, stdout=so.fd,
                         stderr=efd, preexec_fn=pre)
    os.close(so.fd)
    if se:
        os.close(se.fd)
    rc = p.wait()
    so.finish()
    if se:
        se.finish()
    status = ('signal', -rc) if rc < 0 else ('exit', rc)
    declined = os.path.exists(log) and os.path.getsize(log) > 0
    # Files left in TMPDIR (TBLS_SCHEMA after a SIGPIPE, xlsx's excl copies), names without
    # their random digits.
    # Go's go-graphviz creates `go-graphviz/` there at init (the WASM cache), which the Rust
    # build has no use for.
    left = sorted(re.sub(r'\d+', 'N', n) for n in os.listdir(tmpdir) if n != 'go-graphviz')
    res = {'status': status, 'stdout': norm(so.data, tmpdir), 'files': tree(outdir),
           'stderr': norm(se.data, tmpdir) if se else None, 'declined': declined,
           'tmpdir': left}
    shutil.rmtree(tmp, ignore_errors=True)
    return res


def norm(b, tmpdir):
    """Random names in messages: `TMPDIR/TBLS_SCHEMA<digits>`."""
    return re.sub(rb'TBLS_SCHEMA\d+', b'TBLS_SCHEMA<N>', b.replace(tmpdir.encode(), b'$TMPDIR'))


def comparable(mode, res_cap_len):
    """early:K is deterministic only when the output overflows the reader's K bytes plus the
    pipe buffer (the writer then always meets the closed pipe)."""
    if mode.startswith('early:'):
        k = int(mode.split(':')[1])
        return res_cap_len > k + PIPE
    return True


def one_case(a, modes, name, args, work, outdir, env):
    """Every stream combination for one command line: (report lines, counts)."""
    lines, n = [], {'total': 0, 'same': 0, 'declined': 0, 'differ': 0, 'skipped': 0}
    caplen = {}
    for om, em in combos(modes):
        label = '%s [stdout=%s stderr=%s]' % (name, om, em)
        g = run(a.go, args, om, em, work, outdir, env)
        if om == 'cap' and em == 'cap':
            caplen = {'stdout': len(g['stdout']), 'stderr': len(g['stderr'])}
        if a.go_only:
            lines.append('%s %s stdout=%r stderr=%r files=%s' % (
                label, g['status'], g['stdout'][:300], (g['stderr'] or b'')[:300],
                g['files'] if a.v else len(g['files'])))
            continue
        if not (comparable(om, caplen.get('stdout', 1 << 30)) and
                comparable(em, caplen.get('stderr', 1 << 30))):
            n['skipped'] += 1
            continue
        n['total'] += 1
        r = run(a.rust, args, om, em, work, outdir, env)
        if r['declined']:
            n['declined'] += 1
            lines.append('DECLINED ' + label)
            continue
        if name in IMAGE_STDOUT:
            # ADR-013: the images differ by design; what reached stdout is compared by size
            # class (nothing / the fsize limit / something).
            for x in (g, r):
                x['stdout'] = ('image', len(x['stdout']) if om.startswith('fsize')
                               else len(x['stdout']) > 0)
        keys = ('status', 'stdout', 'stderr', 'files', 'tmpdir')
        if all(g[k] == r[k] for k in keys):
            n['same'] += 1
            if a.v:
                lines.append('same %s %s' % (label, g['status']))
            continue
        n['differ'] += 1
        lines.append('DIFFER ' + label)
        for k in keys:
            if g[k] != r[k]:
                gv, rv = g[k], r[k]
                if isinstance(gv, bytes) and len(gv) + len(rv) > 600:
                    gv = '%d bytes %r...' % (len(gv), gv[:200])
                    rv = '%d bytes %r...' % (len(rv), rv[:200])
                lines.append('   %s go=%s\n   %s rs=%s' % (k, gv, ' ' * len(k), rv))
    return lines, n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--only', action='append', default=[])
    ap.add_argument('--modes')
    ap.add_argument('--go', default=GO)
    ap.add_argument('--rust', default=RUST)
    ap.add_argument('--go-only', action='store_true', help='print what Go does, compare nothing')
    ap.add_argument('--scratch', default=os.environ.get('TMPDIR', '/tmp'))
    ap.add_argument('-j', type=int, default=3, help='command lines run in parallel')
    ap.add_argument('-v', action='store_true')
    a = ap.parse_args()
    modes = a.modes.split(',') if a.modes else MODES
    base = tempfile.mkdtemp(prefix='stdio-harness-', dir=a.scratch)
    try:
        work = os.path.join(base, 'work')
        shutil.copytree(FILES, work, symlinks=True)
        bindir = os.path.join(base, 'bin')
        os.makedirs(bindir)
        for name, body in (('tbls-ext', EXT), ('tbls-big', BIG)):
            p = os.path.join(bindir, name)
            with open(p, 'w') as f:
                f.write(body)
            os.chmod(p, 0o755)
        env = {k: v for k, v in os.environ.items() if not k.startswith('RUST_ANYTHING')}
        env['PATH'] = bindir + ':' + env.get('PATH', '/usr/bin:/bin')
        global GOCACHE
        GOCACHE = os.path.join(base, 'gocache')
        os.makedirs(GOCACHE)
        subprocess.run([a.go, 'version'], env=dict(env, TMPDIR=GOCACHE),
                       stdout=subprocess.DEVNULL, check=True)
        before = tree(work)
        todo = [(i, name, args) for i, (name, args) in enumerate(cases())
                if not a.only or any(s in name for s in a.only)]
        total = {'total': 0, 'same': 0, 'declined': 0, 'differ': 0, 'skipped': 0}
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.j) as pool:
            futs = [pool.submit(one_case, a, modes, name, args, work,
                                os.path.join(base, 'out%d' % i), env)
                    for i, name, args in todo]
            for f in futs:
                lines, n = f.result()
                for line in lines:
                    print(line, flush=True)
                for k in total:
                    total[k] += n[k]
        if tree(work) != before:
            print('WARNING: the work directory changed')
            total['differ'] += 1
        if not a.go_only:
            print('cases=%(total)d identical=%(same)d declined=%(declined)d '
                  'mismatched=%(differ)d (skipped, timing-dependent: %(skipped)d)' % total)
        return 1 if total['differ'] else 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
