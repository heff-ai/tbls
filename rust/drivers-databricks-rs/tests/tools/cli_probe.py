#!/usr/bin/env python3
"""Differential proof of the CLI strategies of databricks-sdk-go's default credential chain
(ADR-020 item 3): `databricks-cli` (`databricks version`, `databricks auth token ...`) and
`azure-cli` (`az account show`, `az account get-access-token ...`). Go `./tbls` vs the Rust
front door (RUST_ANYTHING_FALLBACK_LOG: a decline counts as declined) on `out -t json`
against the scripted workspace of frontdoor.py (mock + TLS terminator), with fake `databricks`
and `az` programs first on PATH. Each fake records every call (argv, stdin, the whole
environment in order) and answers as the case says; the token it prints reaches the mock as
the `Authorization` header (compared with every other request).

usage: cli_probe.py [-j N] [--only a,b]
needs: cargo build --example mockserver; tlsfront ($TLSFRONT) as for frontdoor.py.
"""
import json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import frontdoor as fd  # noqa: E402

fd.MOCK = os.environ.get('MOCK', fd.MOCK)

REPO = os.path.abspath(os.path.join(fd.CRATE, '../..'))
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')

FAKE = r'''#!/usr/bin/env python3
import json, os, sys
W = os.environ['CP_W']
name = os.path.basename(sys.argv[0])
args = sys.argv[1:]
stdin = sys.stdin.read()
with open(os.path.join(W, 'calls.jsonl'), 'a') as f:
    f.write(json.dumps({'prog': name, 'args': args, 'stdin': stdin,
                        'env': [k + '=' + v for k, v in os.environ.items()
                                if k != 'RUST_ANYTHING_FALLBACK_LOG']}) + '\n')
spec = json.loads(os.environ.get('CP_SPEC', '{}'))
if name == 'databricks':
    key = 'version' if args[:1] == ['version'] else 'token'
else:
    key = 'account' if args[:2] == ['account', 'show'] else 'token'
    if key == 'token' and '--subscription' in args:
        key = 'token_sub'
    if key == 'token' and '--tenant' in args:
        key = 'token_tenant'
    res = args[args.index('--resource') + 1] if '--resource' in args else ''
    if key.startswith('token') and res.startswith('https://management'):
        key = 'mgmt_' + key
r = spec.get(name, {}).get(key) or spec.get(name, {}).get(key.split('_')[-1] if key.startswith('mgmt_') else key, {})
out = r.get('out')
if out is None:
    if name == 'databricks':
        out = 'Databricks CLI v0.300.0\n' if key == 'version' else json.dumps(
            {'access_token': 'cli-token-1', 'token_type': 'Bearer', 'expiry': '2099-01-01T00:00:00Z'})
    elif key == 'account':
        out = json.dumps({'user': {'name': 'me@example.com', 'type': 'user'}})
    else:
        out = json.dumps({'accessToken': 'az-token-' + ('mgmt' if key.startswith('mgmt') else 'app'),
                          'expiresOn': '2099-01-01 00:00:00.000000', 'tokenType': 'Bearer',
                          'subscription': 's', 'tenant': 't'})
sys.stdout.write(out)
sys.stderr.write(r.get('err', ''))
sys.exit(r.get('exit', 0))
'''

STAMP = re.compile(r'^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ', re.M)


def run(c, binary):
    work = tempfile.mkdtemp(prefix='dbxcli-')
    bindir = os.path.join(work, 'bin')
    os.makedirs(bindir)
    progdir = os.path.join(work, c.get('progdir', 'bin'))
    os.makedirs(progdir, exist_ok=True)
    for name in c.get('progs', ['databricks', 'az']):
        p = os.path.join(progdir, name)
        open(p, 'w').write(c.get('script', {}).get(name, FAKE))
        os.chmod(p, c.get('mode', 0o755))
    for k, v in c.get('files', {}).items():
        open(os.path.join(work, k), 'w').write(v)
    fx = c.get('fixture', 'sdk_auth_databricks_cli')
    scen = json.load(open(os.path.join(fd.FX, fx, 'scenario.json')))
    scen.update(c.get('scenario', {}))
    sp = os.path.join(work, 'scenario.json')
    json.dump(scen, open(sp, 'w'))
    env = {'HOME': os.path.join(work, 'home'), 'PATH': bindir + ':/usr/bin:/bin', 'TZ': 'UTC', 'CP_W': work,
           'CP_SPEC': json.dumps(c.get('spec', {}))}
    os.makedirs(env['HOME'])
    for k, v in c.get('env', {}).items():
        env[k] = v.replace('{W}', work)
    fb = os.path.join(work, 'fallback.log')
    if binary == RUST:
        env['RUST_ANYTHING_FALLBACK_LOG'] = fb
    done = fd.hook_for(sp, False)(None, env)
    dsn = c.get('dsn', 'databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&token=dapi123')
    try:
        p = subprocess.run([binary, 'out', '-t', 'json', dsn], cwd=work, env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=c.get('timeout', 180))
        out, err, code = p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace'), p.returncode
    except subprocess.TimeoutExpired:
        out, err, code = '', 'TIMEOUT', -999
    extra = done()
    calls = open(os.path.join(work, 'calls.jsonl')).read() if os.path.exists(os.path.join(work, 'calls.jsonl')) else ''
    proxy, cert = env.get('HTTPS_PROXY', '-'), env.get('SSL_CERT_FILE', '-')

    def n(s):
        s = s.replace(work, '{{W}}').replace(proxy, '{{PROXY}}').replace(cert, '{{CA}}')
        return STAMP.sub('<stamp> ', s)
    res = {'stdout': n(out), 'stderr': n(err), 'code': code, 'calls': n(calls),
           'requests': json.loads(n(json.dumps(extra['requests']))),
           'declined': os.path.exists(fb) and os.path.getsize(fb) > 0}
    shutil.rmtree(work, ignore_errors=True)
    return res


C = []


def case(name, **kw):
    kw['name'] = name
    C.append(kw)


CLI = {'DATABRICKS_AUTH_TYPE': 'databricks-cli'}
RID = '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/w'
AZ = {'DATABRICKS_AUTH_TYPE': 'azure-cli', 'DATABRICKS_AZURE_RESOURCE_ID': RID}
AZDSN = 'databricks://adb-12.azuredatabricks.net:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&token=dapi123'
AADOK = {'aad_auth': {'status': 302, 'content_type': 'text/html\r\nLocation: https://login.microsoftonline.com/tenant-7/oauth2/authorize', 'body': ''}}
TOK = lambda **kw: json.dumps(dict({'access_token': 'cli-token-1', 'token_type': 'Bearer', 'expiry': '2099-01-01T00:00:00Z'}, **kw))

case('cli_ok', env=CLI)
case('cli_old_version', env=CLI, spec={'databricks': {'version': {'out': 'Databricks CLI v0.250.0\n'}}})
case('cli_dev_version', env=CLI, spec={'databricks': {'version': {'out': 'Databricks CLI v0.0.0-dev+abc\n'}}})
case('cli_version_garbage', env=CLI, spec={'databricks': {'version': {'out': 'hello world\n'}}})
case('cli_version_fails', env=CLI, spec={'databricks': {'version': {'exit': 2, 'err': 'boom\n'}}})
case('cli_token_fails', env=CLI, spec={'databricks': {'token': {'exit': 1, 'err': '  Error: not logged in\n', 'out': ''}}})
case('cli_token_bad_json', env=CLI, spec={'databricks': {'token': {'out': '{"access_token": '}}})
case('cli_token_bad_expiry', env=CLI, spec={'databricks': {'token': {'out': TOK(expiry='soon')}}})
case('cli_token_space_expiry', env=CLI, spec={'databricks': {'token': {'out': TOK(expiry='2099-01-01 10:00:00.123')}}})
case('cli_token_expired', env=CLI, spec={'databricks': {'token': {'out': TOK(expiry='2001-01-01T00:00:00Z')}}})
case('cli_token_type_lower', env=CLI, spec={'databricks': {'token': {'out': TOK(token_type='bearer', access_token='t2')}}})
case('cli_profile', env=dict(CLI, DATABRICKS_CONFIG_PROFILE='p1', DATABRICKS_CONFIG_FILE='{W}/cfg'),
     files={'cfg': '[p1]\nhost = https://dbc-mock.cloud.databricks.com:443\n'})
case('cli_profile_old_cli', env=dict(CLI, DATABRICKS_CONFIG_PROFILE='p1', DATABRICKS_CONFIG_FILE='{W}/cfg'),
     files={'cfg': '[p1]\nhost = https://dbc-mock.cloud.databricks.com:443\n'},
     spec={'databricks': {'version': {'out': 'Databricks CLI v0.200.0\n'}}})
case('cli_path_env', env=dict(CLI, DATABRICKS_CLI_PATH='{W}/bin/databricks'), progs=['databricks'])
case('cli_not_found', env=CLI, progs=[])
case('cli_legacy', env=CLI, progs=['databricks'], script={'databricks': '#!/bin/sh\n# from databricks_cli.cli import cli\nexit 0\n'})
case('cli_scopes_env', env=dict(CLI, DATABRICKS_SCOPES='sql'))
case('az_ok', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK)
case('az_no_location', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location')
case('az_not_installed', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK, progs=[])
case('az_no_subscription', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'account': {'exit': 1, 'err': "No subscription found. Run 'az account set' to select a subscription.\n"}}})
case('az_account_fails', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'account': {'exit': 1, 'err': 'ERROR: something\n'}}})
case('az_token_fails', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'token_tenant': {'exit': 1, 'err': 'ERROR: AADSTS\n', 'out': ''}}})
case('az_mgmt_fails', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'mgmt_token_tenant': {'exit': 1, 'err': 'no mgmt\n', 'out': ''}}})
case('az_service_principal_retry', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'account': {'out': json.dumps({'user': {'name': 'sp', 'type': 'servicePrincipal'}})},
                  'token_tenant': {'exit': 1, 'err': 'federated\n', 'out': ''}}})
case('az_msi', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'account': {'out': json.dumps({'user': {'name': 'systemAssignedIdentity', 'type': 'servicePrincipal'}})}}})
case('az_subscription_no_tenant', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location',
     scenario={'aad_auth': {'status': 302, 'content_type': 'text/html\r\nLocation: /', 'body': ''}})
case('az_subscription_fails', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location',
     scenario={'aad_auth': {'status': 302, 'content_type': 'text/html\r\nLocation: /', 'body': ''}},
     spec={'az': {'token_sub': {'exit': 1, 'err': 'no access to subscription\n', 'out': ''}}})
case('az_short_resource_id', env=dict(AZ, DATABRICKS_AZURE_RESOURCE_ID='/x'), dsn=AZDSN,
     fixture='sdk_auth_azure_cli_no_location', scenario=AADOK)
case('az_port_host_not_azure', env={'DATABRICKS_AUTH_TYPE': 'azure-cli'}, dsn=AZDSN,
     fixture='sdk_auth_azure_cli_no_location', scenario=AADOK)
case('az_tenant_env', env=dict(AZ, ARM_TENANT_ID='tenant-x'), dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location')
case('az_expires_local_tz', env=dict(AZ, TZ='America/New_York'), dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location',
     scenario=AADOK)
case('az_expired_token', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'token_tenant': {'out': json.dumps({'accessToken': 'old', 'expiresOn': '2001-01-01 00:00:00.000000', 'tokenType': 'Bearer'})}}})
case('az_chain_fallthrough_m2m', env={'DATABRICKS_AZURE_RESOURCE_ID': RID}, fixture='sdk_auth_azure_cli_no_location',
     scenario=AADOK, dsn='databricks://adb-12.azuredatabricks.net:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&client_id=cid&client_secret=csec')
case('az_bad_json', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'token_tenant': {'out': '{nope'}}})
case('az_not_azure_host', env=AZ)


# Adversarial cases (wave 10 verification): PATH tricks, odd CLI paths, malformed or noisy
# output, signals.
KILL = '#!/bin/sh\nkill -TERM $$\n'
case('adv_cli_relative_path_entry', env=dict(CLI, PATH='bin:/usr/bin:/bin'))
case('adv_cli_dot_path_entry', env=dict(CLI, PATH='.:/usr/bin:/bin'), progdir='.')
case('adv_cli_empty_path_entry', env=dict(CLI, PATH=':/usr/bin:/bin'), progdir='.')
case('adv_cli_path_env_relative', env=dict(CLI, DATABRICKS_CLI_PATH='bin/databricks'))
case('adv_cli_path_env_dir', env=dict(CLI, DATABRICKS_CLI_PATH='{W}/bin'))
case('adv_cli_path_env_bare', env=dict(CLI, DATABRICKS_CLI_PATH='databricks'))
case('adv_cli_path_env_missing', env=dict(CLI, DATABRICKS_CLI_PATH='{W}/nope/databricks'))
case('adv_cli_not_executable', env=CLI, mode=0o644)
case('adv_cli_killed', env=CLI, progs=['databricks'], script={'databricks': KILL})
case('adv_cli_token_padded', env=CLI, spec={'databricks': {'token': {'out': TOK() + ' ' * 60000}}})
case('adv_cli_token_bom', env=CLI, spec={'databricks': {'token': {'out': '\ufeff' + TOK()}}})
case('adv_cli_token_stderr_noise', env=CLI, spec={'databricks': {'token': {'err': 'warning: something\n'}}})
case('adv_cli_token_empty', env=CLI, spec={'databricks': {'token': {'out': ''}}})
case('adv_cli_token_null_fields', env=CLI, spec={'databricks': {'token': {'out': '{"access_token":null,"expiry":null}'}}})
case('adv_cli_token_no_type', env=CLI, spec={'databricks': {'token': {'out': json.dumps({'access_token': 't3', 'expiry': '2099-01-01T00:00:00Z'})}}})
case('adv_cli_version_crlf', env=CLI, spec={'databricks': {'version': {'out': 'Databricks CLI v0.300.0\r\n'}}})
case('adv_cli_version_prerelease', env=CLI, spec={'databricks': {'version': {'out': 'Databricks CLI v0.296.0-rc.1\n'}}})
case('adv_cli_host_with_path', env=CLI, dsn='databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&token=')
case('adv_az_relative_path_entry', env=dict(AZ, PATH='bin:/usr/bin:/bin'), dsn=AZDSN,
     fixture='sdk_auth_azure_cli_no_location', scenario=AADOK)
case('adv_az_not_executable', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK, mode=0o644)
case('adv_az_killed', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK, progs=['az'],
     script={'az': KILL})
case('adv_az_bad_expires', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'token_tenant': {'out': json.dumps({'accessToken': 'x', 'expiresOn': '2099-01-01T00:00:00Z', 'tokenType': 'Bearer'})}}})
case('adv_az_expires_on_epoch_only', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'token_tenant': {'out': json.dumps({'accessToken': 'x', 'expires_on': 4070908800, 'tokenType': 'Bearer'})}}})
case('adv_az_account_garbage', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'account': {'out': 'not json'}}})
case('adv_az_token_bom', env=AZ, dsn=AZDSN, fixture='sdk_auth_azure_cli_no_location', scenario=AADOK,
     spec={'az': {'token_tenant': {'out': '\ufeff' + json.dumps({'accessToken': 'x', 'expiresOn': '2099-01-01 00:00:00.000000', 'tokenType': 'Bearer'})}}})


def main():
    a = sys.argv[1:]
    jobs = int(a[a.index('-j') + 1]) if '-j' in a else 3
    cases = C
    if '--only' in a:
        only = a[a.index('--only') + 1].split(',')
        cases = [c for c in cases if c['name'] in only]
    tot = {'cases': 0, 'identical': 0, 'declined': 0, 'mismatched': 0}
    keys = ('stdout', 'stderr', 'code', 'calls', 'requests')

    def one(c):
        return c, run(c, GO), run(c, RUST)
    with ThreadPoolExecutor(jobs) as ex:
        for c, g, r in ex.map(one, cases):
            tot['cases'] += 1
            v = 'declined' if r['declined'] else ('identical' if all(g[k] == r[k] for k in keys) else 'mismatched')
            tot[v] += 1
            print('%-30s %-10s go=%s rust=%s %s' % (c['name'], v, g['code'], r['code'],
                                                    g['stdout'].strip()[-140:].replace('\n', ' | ')), flush=True)
            if v == 'mismatched':
                for k in keys:
                    if g[k] != r[k]:
                        print('   %s go:   %s' % (k, json.dumps(g[k])[:2000]))
                        print('   %s rust: %s' % (k, json.dumps(r[k])[:2000]))
    print('TOTAL', json.dumps(tot))
    sys.exit(1 if tot['mismatched'] else 0)


if __name__ == '__main__':
    main()
