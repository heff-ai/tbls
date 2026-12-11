#!/usr/bin/env python3
"""Differential harness for gonet against tbls' released Linux build (`netgo`, ADR-021).

Runs every scenario of scenarios.py twice, under the same /etc/resolv.conf, /etc/hosts,
/etc/nsswitch.conf (or a whole replacement /etc), host name, environment and scripted DNS
servers (fakedns.py), in private mount + UTS namespaces (`unshare -mu`, needs root), and
compares the outputs:

  probe mode (default): Go's net package built like the releases (goprobe.go.txt, `-tags
      netgo`, static) against gonet's `examples/probe.rs` (`OK <addr>`, `OK [ips]` or Go's
      error text);
  e2e mode (--e2e): the tbls release build itself (`tbls out -t json pg://...`) against the
      Rust front door, for every `dial tcp` probe with a numeric port: the whole stack's
      stdout, stderr and exit code. A front door run that falls back to Go counts as
      declined (RUST_ANYTHING_FALLBACK_LOG).

Scenarios marked `deviation` (GODEBUG netdns debug levels, D6) compare stdout only and list
the stderr difference as an approved deviation.

Environment: GOPROBE (Go probe), RSPROBE (default: the crate's target/debug/examples/probe),
TBLS_GO (tbls netgo build) and TBLS_RS (front door, default rust/app/target/debug/tbls) for
--e2e. Arguments: [--e2e] [name-filter]. Exit status 1 when anything differs.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(os.path.dirname(HERE))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(CRATE)))
sys.path.insert(0, HERE)
import scenarios  # noqa: E402

E2E = '--e2e' in sys.argv
args = [a for a in sys.argv[1:] if a != '--e2e']
flt = args[0] if args else ''
GO = os.environ.get('GOPROBE', '')
RS = os.environ.get('RSPROBE', os.path.join(CRATE, 'target', 'debug', 'examples', 'probe'))
TBLS_GO = os.environ.get('TBLS_GO', '')
TBLS_RS = os.environ.get('TBLS_RS', os.path.join(REPO, 'rust', 'app', 'target', 'debug', 'tbls'))
if E2E and not TBLS_GO:
    sys.exit('set TBLS_GO to the netgo build of tbls')
if not E2E and not GO:
    sys.exit('set GOPROBE to the Go probe (goprobe.go.txt built with -tags netgo)')

# A listener for successful dials. It reads what the client sends (the e2e mode's
# PostgreSQL startup message) before closing, so the client always sees EOF, never a reset
# that depends on timing.
ls = socket.socket()
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(('127.0.0.1', 47001))
ls.listen(64)


def drain(c):
    c.settimeout(2)
    try:
        c.recv(65536)
    except OSError:
        pass
    c.close()


def acc():
    while True:
        c, _ = ls.accept()
        threading.Thread(target=drain, args=(c,), daemon=True).start()


threading.Thread(target=acc, daemon=True).start()


def norm(s):
    s = re.sub(r'(\d+\.\d+\.\d+\.\d+):\d+->', r'\1:PORT->', s)
    s = re.sub(r'\[([0-9a-f:]+)\]:\d+->', r'[\1]:PORT->', s)
    return s.strip()


def q(s):
    return "'" + s.replace("'", "'\\''") + "'"


def write(path, v):
    if isinstance(v, dict) and v.get('dir'):
        os.makedirs(path, exist_ok=True)
    else:
        with open(path, 'w') as f:
            f.write(v)


def setup(sc, d):
    """The shell lines that build the scenario's namespace."""
    files = {'resolv.conf': sc.get('resolv'), 'hosts': sc.get('hosts', '127.0.0.1 localhost\n'),
             'nsswitch.conf': sc.get('nss', 'hosts: files dns\n')}
    script = ['set -e']
    if sc.get('nscd'):
        script += ['mount -t tmpfs none /run', 'mkdir -p /run/nscd', 'touch /run/nscd/socket']
    if sc.get('absent'):
        etc = f'{d}/etc'
        os.makedirs(etc, exist_ok=True)
        for k, v in list(files.items()) + list(sc.get('etc', {}).items()):
            if v is not None:
                write(f'{etc}/{k}', v)
        script.append(f'mount --bind {etc} /etc')
    else:
        for k, v in files.items():
            p = f'{d}/{k}'
            write(p, v or '')
            script.append(f'mount --bind {p} /etc/{k}')
    for k, v in sc.get('extra', {}).items():
        write(f'{d}/{k}', v)
    if sc.get('hostname'):
        script.append(f'hostname {sc["hostname"]}')
    return script


def run(sc, d, argv, extra_env=None, cwd=None):
    script = setup(sc, d)
    env = {k: v.replace('{d}', d) for k, v in sc.get('env', {}).items()}
    env.update(extra_env or {})
    if cwd:
        script.append(f'cd {q(cwd)}')
    script.append('exec env ' + ' '.join(f'{k}={q(v)}' for k, v in env.items()) + ' '
                  + ' '.join(q(a) for a in argv))
    r = subprocess.run(['unshare', '-mu', '--propagation', 'private', 'sh', '-c', '\n'.join(script)],
                       capture_output=True, text=True, timeout=180)
    return norm(r.stdout), norm(r.stderr), r.returncode


def e2e_dsn(probe):
    if len(probe) != 3 or probe[0] != 'dial' or probe[1] != 'tcp':
        return None
    host, _, port = probe[2].rpartition(':')
    if not port.isdigit() or not host or any(c in host for c in '%\\[] ') or len(host) > 200:
        return None
    return f'pg://u:p@{host}:{port}/db?sslmode=disable'


tot = same = unsup = diff = dev = skipped = 0
for sc in scenarios.S:
    if flt and flt not in sc['name']:
        continue
    srv = None
    if sc.get('dns'):
        srv = subprocess.Popen([sys.executable, '-I', os.path.join(HERE, 'fakedns.py'), json.dumps(sc['dns'])],
                               stdout=subprocess.PIPE, text=True)
        srv.stdout.readline()
    try:
        with tempfile.TemporaryDirectory() as d:
            for probe in sc['probes']:
                if E2E:
                    dsn = e2e_dsn(probe)
                    if dsn is None:
                        skipped += 1
                        continue
                    work = os.path.join(d, 'work')
                    os.makedirs(work, exist_ok=True)
                    home = {'HOME': os.path.join(d, 'home')}
                    os.makedirs(home['HOME'], exist_ok=True)
                    g = run(sc, d, [TBLS_GO, 'out', '-t', 'json', dsn], home, work)
                    fb = os.path.join(d, 'fallback.log')
                    if os.path.exists(fb):
                        os.remove(fb)
                    r = run(sc, d, [TBLS_RS, 'out', '-t', 'json', dsn],
                            dict(home, RUST_ANYTHING_FALLBACK_LOG=fb), work)
                    declined = os.path.exists(fb) and os.path.getsize(fb) > 0
                    label = dsn
                else:
                    g = run(sc, d, [GO] + probe)
                    r = run(sc, d, [RS] + probe)
                    declined = r[0].startswith('UNSUPPORTED')
                    label = ' '.join(probe)
                tot += 1
                for group in sc.get('either', []):
                    # Go's nondeterminism (rotate): each text of the group is one of Go's outcomes.
                    g = tuple(x.replace(group[1], group[0]) if isinstance(x, str) else x for x in g)
                    r = tuple(x.replace(group[1], group[0]) if isinstance(x, str) else x for x in r)
                if declined:
                    unsup += 1
                    tag = 'DECLINED'
                elif r == g:
                    same += 1
                    tag = 'SAME'
                elif sc.get('deviation') and r[0] == g[0] and r[2] == g[2]:
                    dev += 1
                    tag = 'DEVIATION'
                else:
                    diff += 1
                    tag = 'DIFF'
                print(f'[{tag}] {sc["name"]}: {label}\n    go:   {g}')
                if tag != 'SAME':
                    print(f'    rust: {r}' + (f'\n    ({sc["deviation"]})' if tag == 'DEVIATION' else ''))
    finally:
        if srv:
            srv.kill()
            srv.wait()
print(f'\nTOTAL {tot}: same {same}, approved deviation {dev}, declined {unsup}, DIFF {diff}'
      + (f' (skipped {skipped} probes the e2e mode cannot express)' if E2E else ''))
sys.exit(1 if diff else 0)
