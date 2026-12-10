#!/usr/bin/env python3
"""Adversarial front-door cases for DynamoDB (independent verification, 2026-12-10): Go `./tbls`
vs the Rust front door over the core command matrix, on variants of the offline fixtures that
run.py does not cover: CA bundle and system-pool edge cases, endpoint URL shapes, proxy and
NO_PROXY combinations, env/DSN precedence, retry settings against failing servers, and a
`diff` between a DynamoDB DSN and a json:// schema. Each variant is an existing case
(../fixtures/aws/cases) with its env/DSN changed and its server ports moved (23100+), so the
variants can run in parallel with each other.

usage: adversarial.py [results.json] [-j N] [--only name,...]  (needs cargo build --example mockserver)
"""
import json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as base  # noqa: E402
fc, fm = base.fc, base.fm

CASES = os.path.join(base.FX, 'aws/cases')


def load(name):
    return json.load(open(os.path.join(CASES, name + '.json')))


# (label, base case, env changes (None value: remove), dsn or None)
V = [
    ('ca_bundle_is_dir', 'https_custom_endpoint', {'AWS_CA_BUNDLE': '$TMP/home'}, None),
    ('ca_bundle_empty_file', 'https_custom_endpoint', {'AWS_CA_BUNDLE': '$TMP/empty.pem'}, None),
    ('ssl_cert_file_system_pool', 'https_custom_endpoint',
     {'AWS_CA_BUNDLE': None, 'SSL_CERT_FILE': '$FIXTURES/certs/ca.pem'}, None),
    ('ssl_cert_dir_system_pool', 'https_custom_endpoint',
     {'AWS_CA_BUNDLE': None, 'SSL_CERT_FILE': '$TMP/none.pem', 'SSL_CERT_DIR': '$FIXTURES/certs'}, None),
    ('ca_bundle_and_ssl_cert_file_wrong', 'https_custom_endpoint',
     {'SSL_CERT_FILE': '$FIXTURES/aws/not-a-bundle.pem'}, None),
    ('endpoint_no_scheme', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'localhost:PORT0'}, None),
    ('endpoint_bad_ipv6', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'https://[::1'}, None),
    ('endpoint_upper_scheme', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'HTTPS://localhost:PORT0'}, None),
    ('endpoint_userinfo', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'https://u:p@localhost:PORT0'}, None),
    ('endpoint_query', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'https://localhost:PORT0/?x=1'}, None),
    ('endpoint_escaped_path', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'https://localhost:PORT0/a%2Fb/'}, None),
    ('endpoint_opaque_with_path', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'localhost:PORT0/x?y=1#f'}, None),
    ('endpoint_ip_not_in_cert', 'https_custom_endpoint', {'AWS_ENDPOINT_URL': 'https://127.0.0.1:PORT0'}, None),
    ('endpoint_service_beats_global', 'https_custom_endpoint',
     {'AWS_ENDPOINT_URL': 'https://localhost:1', 'AWS_ENDPOINT_URL_DYNAMODB': 'https://localhost:PORT0'}, None),
    ('endpoint_empty_service_value', 'https_custom_endpoint', {'AWS_ENDPOINT_URL_DYNAMODB': ''}, None),
    ('proxy_refused_https', 'https_custom_endpoint', {'HTTPS_PROXY': 'http://127.0.0.1:1'}, None),
    ('proxy_malformed', 'https_custom_endpoint', {'HTTPS_PROXY': 'http://[::1'}, None),
    ('proxy_no_proxy_localhost', 'https_custom_endpoint',
     {'HTTPS_PROXY': 'http://127.0.0.1:1', 'NO_PROXY': 'localhost'}, None),
    ('proxy_no_proxy_star_lower', 'https_custom_endpoint',
     {'https_proxy': 'http://127.0.0.1:1', 'no_proxy': '*'}, None),
    ('proxy_http_endpoint_localhost_bypass', 'http_endpoint_session_token',
     {'HTTP_PROXY': 'http://127.0.0.1:1'}, None),
    ('dsn_region_vs_env_region', 'https_custom_endpoint', {'AWS_REGION': 'eu-west-1'}, 'dynamodb://us-west-2'),
    ('dsn_region_upper', 'https_custom_endpoint', {}, 'dynamodb://AP-NORTHEAST-1'),
    ('dsn_with_path_and_query', 'https_custom_endpoint', {}, 'dynamodb://ap-northeast-1/extra?x=1'),
    ('defaults_mode_in_region', 'https_custom_endpoint', {'AWS_DEFAULTS_MODE': 'in-region'}, None),
    ('defaults_mode_mobile', 'https_custom_endpoint', {'AWS_DEFAULTS_MODE': 'mobile'}, None),
    ('max_attempts_1_on_500', 'error_500_then_ok', {'AWS_MAX_ATTEMPTS': '1'}, None),
    ('max_attempts_0_on_500', 'error_500_then_ok', {'AWS_MAX_ATTEMPTS': '0'}, None),
    ('session_token_empty', 'https_custom_endpoint', {'AWS_SESSION_TOKEN': ''}, None),
    ('ua_app_id_long', 'https_custom_endpoint', {'AWS_SDK_UA_APP_ID': 'x' * 60}, None),
    ('shared_credentials_is_dir', 'https_custom_endpoint',
     {'AWS_ACCESS_KEY_ID': None, 'AWS_SECRET_ACCESS_KEY': None,
      'AWS_SHARED_CREDENTIALS_FILE': '$TMP/home', 'AWS_EC2_METADATA_DISABLED': 'true'}, None),
    ('dualstack_with_custom_endpoint', 'https_custom_endpoint', {'AWS_USE_DUALSTACK_ENDPOINT': 'true'}, None),
]


def variants():
    out = []
    for i, (label, src, envd, dsn) in enumerate(V):
        c = load(src)
        txt = json.dumps(c)
        ports = sorted({s['port'] for s in c.get('servers', [])})
        newp = {}
        for j, p in enumerate(ports):
            newp[p] = 23100 + i * 10 + j
        for p, q in newp.items():
            txt = txt.replace(str(p), str(q))
        c = json.loads(txt)
        for k, v in envd.items():
            if v is None:
                c['env'].pop(k, None)
            else:
                v = v.replace('PORT0', str(newp[ports[0]]) if ports else '1')
                c['env'][k] = v
        if dsn:
            c['dsn'] = dsn
        files = dict(c.get('files', {}))
        if label == 'ca_bundle_empty_file':
            files['$TMP/empty.pem'] = ''
        c['files'] = files
        out.append((label, c))
    return out


def cases(tmpdir):
    out = []
    for label, c in variants():
        p = os.path.join(tmpdir, label + '.json')
        json.dump(c, open(p, 'w'))
        sub = lambda s: s.replace('$TMP', '{{W}}').replace('$FIXTURES', base.FX)
        dsn = sub(c['dsn'])
        steps, files = fm.matrix(dsn)
        steps = fc.core(steps)
        if label == 'dsn_region_upper':  # diff against a json:// source
            steps.append(('diff-json', ['diff', dsn, 'json://{{W}}/s.json']))
            files['{{W}}/s.json'] = '{"name":"x","tables":[]}'
        for k, v in c.get('files', {}).items():
            files['{{W}}/' + k[5:]] = sub(v)
        env = {k: sub(v) for k, v in c['env'].items()}
        out.append(fc.Case(label, steps, files, env, base.hook_for(p, c), base.norm, 240))
    return out


if __name__ == '__main__':
    d = tempfile.mkdtemp(prefix='ddbadv-')
    sys.exit(fc.run(cases(d), sys.argv[1:]))
