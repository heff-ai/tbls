#!/usr/bin/env python3
"""Front-door proof for DynamoDB production-style endpoints: Go `./tbls` vs the Rust front
door (`rust/app/target/debug/tbls`) against the scripted AWS endpoints of every offline case
(../fixtures/aws/cases: DynamoDB, STS, SSO, SSO OIDC, IMDS, container credentials; HTTPS
with the scratch CA through AWS_CA_BUNDLE, CONNECT proxies through HTTPS_PROXY, custom
endpoints through AWS_ENDPOINT_URL), over the command matrix of
rust/scripts/frontdoor_matrix.py (via frontdoor_cloud.py). Each command gets fresh servers
(`examples/mockserver.rs`); stdout, stderr, exit code, written files, every request the
servers saw and the case's `check_files` (SSO token cache) are compared.

Unlike tests/aws.rs, both binaries run on the real clock and random source: SigV4 dates and
signatures, invocation ids, `ttl=` values, session names and timestamps in written cache
files are normalized; retry backoffs really sleep. ADR-019: the `User-Agent` tokens the port
does not send (aws-sdk-go-v2's `os/`, `lang/`, `md/`, `exec-env/` and `m/...` usage analytics)
are removed from the requests of Go's runs only; the port's are compared as sent.

usage: run.py [results.json] [-j N] [--only case,case]   (needs cargo build --example mockserver)
"""
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
sys.path.insert(0, os.path.join(CRATE, '../scripts'))
import frontdoor_cloud as fc  # noqa: E402
import frontdoor_matrix as fm  # noqa: E402

FX = os.path.join(CRATE, 'tests/fixtures')
MOCK = os.path.join(CRATE, 'target/debug/examples/mockserver')
FULL = {'https_custom_endpoint', 'default_endpoint_via_proxy', 'shared_config_ca_bundle',
        'imds_v2', 'web_identity_env', 'sso_session_valid_token', 'assume_role_source_profile',
        'container_full_uri_token', 'error_500_then_ok'}

SUBS = [
    (re.compile(r'\b\d{8}T\d{6}Z\b'), '<amzdate>'),
    (re.compile(r'Credential=([A-Za-z0-9]+)/\d{8}/'), r'Credential=\1/<date>/'),
    (re.compile(r'Signature=[0-9a-f]{64}'), 'Signature=<sig>'),
    (re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'), '<uuid>'),
    (re.compile(r'aws-go-sdk-\d+'), 'aws-go-sdk-<n>'),
    (re.compile(r'RoleSessionName=\d{19}\b'), 'RoleSessionName=<unix-nanos>'),
    (re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z'), '<time>'),
    (re.compile(r'SDK \d{4}/\d\d/\d\d \d\d:\d\d:\d\d'), 'SDK <stamp>'),
    (re.compile(r'X-Amz-Security-Token=[^&\s]+'), 'X-Amz-Security-Token=<t>'),
]


ADR019_UA = re.compile(r'(User-Agent: aws-sdk-go-v2/)([^\r\n]*)')
ADR019_DROPPED = ('os/', 'lang/', 'md/', 'exec-env/', 'm/')


def adr019_ua(s):
    """Removes the User-Agent tokens ADR-019 drops (aws-sdk-go-v2 usage analytics)."""
    return ADR019_UA.sub(lambda m: m.group(1) + ' '.join(
        t for t in m.group(2).split(' ') if not t.startswith(ADR019_DROPPED)), s)


def norm(s):
    for r, t in SUBS:
        s = r.sub(t, s)
    return s


def hook_for(path, case):
    def hook(step, env):
        m = subprocess.Popen([MOCK, path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        if case.get('servers'):
            m.stdout.readline()  # "ready"
        work = os.path.dirname(env['TMPDIR'])
        go_side = 'RUST_ANYTHING_FALLBACK_LOG' not in env

        def done():
            out, _ = m.communicate('\n', timeout=60)
            lines = out.splitlines()
            log = json.loads(lines[-1]) if lines and lines[-1].startswith('[') else []
            files = {}
            for p in case.get('check_files', []):
                real = p.replace('$TMP', work)
                files[p] = norm(open(real).read()) if os.path.exists(real) else '<missing>'
                d = os.path.dirname(real)
                files[p + ' (dir)'] = sorted(os.listdir(d)) if os.path.isdir(d) else None
            reqs = [norm(r.replace(work, '$TMP')) for r in log]
            if go_side:
                reqs = [adr019_ua(r) for r in reqs]
            return {'requests': reqs, 'check_files': files}
        return done
    return hook


def cases():
    d = os.path.join(FX, 'aws/cases')
    out = []
    for f in sorted(os.listdir(d)):
        name = f[:-5]
        c = json.load(open(os.path.join(d, f)))
        sub = lambda s: s.replace('$TMP', '{{W}}').replace('$FIXTURES', FX)
        dsn = sub(c['dsn'])
        steps, files = fm.matrix(dsn)
        if name not in FULL:
            steps = fc.core(steps)
        for k, v in c.get('files', {}).items():
            assert k.startswith('$TMP/'), k
            files['{{W}}/' + k[5:]] = sub(v)
        env = {k: sub(v) for k, v in c['env'].items()}
        out.append(fc.Case(name, steps, files, env, hook_for(os.path.join(d, f), c), norm, 240))
    return out


if __name__ == '__main__':
    sys.exit(fc.run(cases(), sys.argv[1:]))
