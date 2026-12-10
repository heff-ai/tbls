#!/usr/bin/env python3
"""Adversarial front-door cases for Snowflake (independent verification, 2026-12-10): Go
`./tbls` vs the Rust front door over the core command matrix, on variants run.py does not
cover: proxy environment rules (loopback bypass, refused proxy), platform-detection
environment variables, `tracing`, session/heartbeat DSN options, DSN option errors, error
scenarios over HTTPS, a `dsn.tls` config and `diff` against a json:// schema. Same mock,
normalization and ADR-019 telemetry accounting as run.py.

usage: adversarial.py [results.json] [-j N] [--only name,...]
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as base  # noqa: E402
fc, fm = base.fc, base.fm

LOCAL = 'sf://tbls_user:secret@127.0.0.1:$PORT$/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&protocol=http'
HOSTED = 'sf://tbls_user:secret@myaccount.snowflakecomputing.com/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount'
OFF = {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'true'}

# (name, scenario, dsn, env, https)
V = [
    ('platform_env_detectors', 'tpch_json.json', LOCAL, {'GITHUB_ACTIONS': 'true', 'LAMBDA_TASK_ROOT': '/var/task'}, None),
    # Platform detection settings that made the port decline before ADR-019 dropped detection
    # (Go's outcome needed aws-sdk-go-v2): Go detects (endpoints refused locally), the front
    # door sends ["disabled"]; everything else must be identical.
    ('platform_aws_imds_endpoint', 'tpch_json.json', LOCAL, {'AWS_EC2_METADATA_SERVICE_ENDPOINT': 'http://127.0.0.1:1'}, None),
    ('platform_aws_endpoint_url', 'tpch_json.json', LOCAL, {'AWS_ENDPOINT_URL': 'http://127.0.0.1:1'}, None),
    ('platform_aws_creds_region', 'tpch_json.json', LOCAL, {'AWS_ACCESS_KEY_ID': 'AKIDEXAMPLE', 'AWS_SECRET_ACCESS_KEY': 'x',
                                                           'AWS_REGION': 'us-east-1', 'AWS_ENDPOINT_URL_STS': 'http://127.0.0.1:1'}, None),
    ('platform_disable_upper', 'tpch_json.json', LOCAL, {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'TRUE'}, None),
    ('platform_disable_other', 'tpch_json.json', LOCAL, {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': '1',
                                                        'K_SERVICE': 's', 'K_REVISION': 'r', 'K_CONFIGURATION': 'c'}, None),
    ('http_proxy_loopback_bypass', 'tpch_json.json', LOCAL, dict(OFF, HTTP_PROXY='http://127.0.0.1:1'), None),
    ('http_proxy_localhost_bypass', 'tpch_json.json', LOCAL.replace('127.0.0.1', 'localhost'),
     dict(OFF, http_proxy='http://127.0.0.1:1'), None),
    ('https_proxy_refused', None, HOSTED + '&loginTimeout=1', dict(OFF, HTTPS_PROXY='http://127.0.0.1:1'), None),
    ('https_proxy_malformed', None, HOSTED + '&loginTimeout=1', dict(OFF, HTTPS_PROXY='http://[::1'), None),
    ('https_err_login_failed', 'err_login_failed.json', HOSTED, dict(OFF), 'trusted'),
    ('https_telemetry_close_errors', 'telemetry_and_close_errors.json', HOSTED + '&maxRetryCount=1', dict(OFF), 'trusted'),
    ('https_untrusted_ocsp_fail_open', 'tpch_json.json', HOSTED + '&loginTimeout=1&ocspFailOpen=false', dict(OFF), 'untrusted'),
    ('tracing_debug', 'tpch_json.json', LOCAL + '&tracing=debug', dict(OFF), None),
    ('tracing_info', 'tpch_json.json', LOCAL + '&tracing=info', dict(OFF), None),
    ('tracing_bogus', 'tpch_json.json', LOCAL + '&tracing=loud', dict(OFF), None),
    ('keep_session_alive', 'tpch_json.json', LOCAL + '&keepSessionAlive=true', dict(OFF), None),
    ('client_session_keep_alive', 'tpch_json.json', LOCAL + '&clientSessionKeepAlive=true', dict(OFF), None),
    ('disable_qcc', 'tpch_json.json', LOCAL + '&disableQueryContextCache=true', dict(OFF), None),
    ('validate_default_params_false', 'tpch_json.json', LOCAL + '&validateDefaultParameters=false', dict(OFF), None),
    ('login_timeout_bad', None, LOCAL + '&loginTimeout=abc', dict(OFF), None),
    ('lowercase_db_schema', 'tpch_json.json', LOCAL.replace('SNOWFLAKE_SAMPLE_DATA/TPCH_SF1', 'snowflake_sample_data/tpch_sf1'), dict(OFF), None),
    ('telemetry_on_json_diff', 'telemetry_and_close_errors.json', LOCAL + '&maxRetryCount=1', dict(OFF), None),
]


def cases():
    out = []
    for name, scen, dsn0, env, https in V:
        port = fc.free_port()
        dsn = dsn0.replace('$PORT$', str(port))
        steps, files = fm.matrix(dsn)
        steps = fc.core(steps)
        if name == 'telemetry_on_json_diff':
            steps.append(('diff-json', ['diff', dsn, 'json://s.json']))
            files['s.json'] = '{"name":"x","tables":[]}'
        if name == 'tracing_info':  # dsn.tls is MySQL-only in Go's Analyze
            files['cfg3.yml'] = 'dsn:\n  url: %s\n  tls:\n    ca: nope.pem\n' % json.dumps(dsn)
            steps.append(('cfg-dsn-tls', ['out', '-t', 'json', '-c', 'cfg3.yml']))
        sp = os.path.join(base.FX, 'scenarios', scen) if scen else None
        out.append(fc.Case(name, steps, files, env, base.hook_for(sp, port, https), base.norm, 180))
    return out


if __name__ == '__main__':
    code = fc.run(cases(), sys.argv[1:])
    print('ADR-019 telemetry uploads left out: go=%(go)d rust=%(rust)d (declined steps, run by Go: '
          '%(fallback)d), Go telemetry log lines=%(go_log_lines)d' % base.TELEMETRY)
    print('ADR-019 platform detection: Go logins with a detected PLATFORM list: %(go_detected)d; '
          'front-door logins without ["disabled"]: %(rust_not_disabled)d' % base.PLATFORMS)
    sys.exit(1 if code or base.TELEMETRY['rust'] or base.PLATFORMS['rust_not_disabled'] else 0)
