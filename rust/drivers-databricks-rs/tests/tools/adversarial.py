#!/usr/bin/env python3
"""Adversarial front-door cases for Databricks (independent verification, 2026-12-10): Go
`./tbls` vs the Rust front door over the core command matrix, on variants frontdoor.py does
not cover: host-metadata answers (5xx with an API error body, HTML 403, `{account_id}`
templates with and without an account), feature-flag answers (malformed, 429, telemetry on
together with a failing session), proxy/CA environment (refused proxy, lower-case proxy
variable, untrusted CA), a `dsn.tls` config and a `diff` against a json:// schema. Same mock,
TLS terminator, normalization and ADR-019 accounting as frontdoor.py.

usage: adversarial.py [results.json] [-j N] [--only name,...]
"""
import copy, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import frontdoor as base  # noqa: E402
fc, fm = base.fc, base.fm

TELE_ON = {'status': 200, 'body': {'flags': [
    {'name': 'databricks.partnerplatform.clientConfigsFeatureFlags.enableTelemetryForGoDriver',
     'value': 'true'}], 'ttl_seconds': 900}}

# (name, fixture, scenario changes, env changes, dsn or None)
V = [
    ('hm_500_api_error', 'basic', {'host_metadata': {'status': 500, 'body': {'error_code': 'INTERNAL_ERROR', 'message': 'boom'}}}, {}, None),
    ('hm_403_html', 'basic', {'host_metadata': {'status': 403, 'body': '<html>denied</html>', 'content_type': 'text/html'}}, {}, None),
    ('hm_account_template_with_account', 'basic', {'host_metadata': {'status': 200, 'body': {
        'oidc_endpoint': 'https://dbc-mock.cloud.databricks.com/oidc/accounts/{account_id}/', 'account_id': 'acc-1',
        'workspace_id': '123', 'cloud': 'aws'}}}, {}, None),
    ('hm_account_template_no_account', 'basic', {'host_metadata': {'status': 200, 'body': {
        'oidc_endpoint': 'https://x/{account_id}', 'workspace_id': '1'}}}, {}, None),
    ('hm_empty_object', 'basic', {'host_metadata': {'status': 200, 'body': {}}}, {}, None),
    ('hm_null', 'basic', {'host_metadata': {'status': 200, 'body': None}}, {}, None),
    ('ff_malformed', 'basic', {'feature_flags': {'status': 200, 'body': '{"flags": ['}}, {}, None),
    ('ff_429', 'basic', {'feature_flags': {'status': 429, 'body': ''}}, {}, None),
    ('ff_flags_not_array', 'basic', {'feature_flags': {'status': 200, 'body': {'flags': 'x'}}}, {}, None),
    ('ff_503', 'basic', {'feature_flags': {'status': 503, 'body': 'busy'}}, {}, None),
    ('ff_502_nested', 'nested', {'feature_flags': {'status': 502, 'body': ''}}, {}, None),
    ('telemetry_on_open_session_401', 'err_open_session_401', {'feature_flags': TELE_ON}, {}, None),
    ('telemetry_on_m2m', 'm2m', {'feature_flags': TELE_ON}, {}, None),
    ('proxy_refused', 'basic', {}, {'PROXY_OVERRIDE': 'http://127.0.0.1:1'}, None),
    ('proxy_lowercase', 'basic', {}, {'LOWERCASE_PROXY': '1'}, None),
    ('untrusted_ca', 'basic', {}, {'DROP_CA': '1'}, None),
    ('diff_vs_json', 'basic', {}, {}, None),
]


def mutate(fixture, changes):
    scen = json.load(open(os.path.join(base.FX, fixture, 'scenario.json')))
    scen = copy.deepcopy(scen)
    for k, v in changes.items():
        scen[k] = v
    return scen


def wrap_hook(hook, envd):
    def h(step, env):
        done = hook(step, env)
        if 'PROXY_OVERRIDE' in envd:
            env['HTTPS_PROXY'] = env['HTTP_PROXY'] = envd['PROXY_OVERRIDE']
        if 'LOWERCASE_PROXY' in envd:
            env['https_proxy'] = env.pop('HTTPS_PROXY')
            env.pop('HTTP_PROXY', None)
        if 'DROP_CA' in envd:
            env.pop('SSL_CERT_FILE', None)
        return done
    return h


def cases(tmp):
    out = []
    for name, fixture, changes, envd, dsn in V:
        case = json.load(open(os.path.join(base.FX, fixture, 'case.json')))
        scen = mutate(fixture, changes)
        sp = os.path.join(tmp, name + '.json')
        json.dump(scen, open(sp, 'w'))
        dsn = dsn or case['dsn']
        steps, files = fm.matrix(dsn)
        steps = fc.core(steps)
        if name == 'diff_vs_json':
            steps.append(('diff-json', ['diff', dsn, 'json://s.json']))
            files['s.json'] = '{"name":"x","tables":[]}'
            files['cfg3.yml'] = 'dsn:\n  url: %s\n  tls:\n    ca: nope.pem\n' % json.dumps(dsn)
            steps.append(('cfg-dsn-tls', ['out', '-t', 'json', '-c', 'cfg3.yml']))
        telemetry = (changes.get('feature_flags') is TELE_ON or fixture == 'unsupported_telemetry_enabled'
                     or base.flags_failing(sp))
        hook = wrap_hook(base.hook_for(sp, case.get('unordered')), envd)
        out.append(fc.Case(name, steps, files, dict(case.get('env', {})), hook,
                           base.telemetry_norm if telemetry else base.norm, 240))
    return out


if __name__ == '__main__':
    code = fc.run(cases(tempfile.mkdtemp(prefix='dbxadv-')), sys.argv[1:])
    print('ADR-019 /telemetry-ext uploads left out: go=%(go)d rust=%(rust)d (fallback %(fallback)d); '
          'Go RoundTripper lines: %(go_log_lines)d; feature-flag GETs: go=%(go_flags)d rust=%(rust_flags)d'
          % base.TELEMETRY)
    sys.exit(1 if code or base.TELEMETRY['rust'] or base.TELEMETRY['rust_flags'] else 0)
