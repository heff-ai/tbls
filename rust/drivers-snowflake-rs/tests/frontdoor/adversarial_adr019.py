#!/usr/bin/env python3
"""ADR-019 verification cases for Snowflake (independent verifier, 2026-12-11): Go `./tbls`
with platform detection ON (no SNOWFLAKE_DISABLE_PLATFORM_DETECTION unless a case sets it) vs
the Rust front door, which has no detection and no telemetry. Covers what run.py and
adversarial.py leave out: every scenario family (auth, errors, retries, session renewal,
chunks, gzip, query polling) with detection on, the detector environments (Azure Functions,
Azure managed identity, Cloud Run job, Lambda, GitHub Actions), AWS SDK configuration that
detection reads (missing profile, malformed or unreadable config, IMDS disabled, static keys
without region, `credential_process`), the kill-switch spellings, gosnowflake's
`SF_TELEMETRY_DISABLE_CONNECTION_SHAPE`, and HTTPS with telemetry enabled. Same mock,
normalization and ADR-019 accounting as run.py (PLATFORM and /telemetry/send left out and
counted; the front door must send neither a detected PLATFORM nor any upload).

usage: adversarial_adr019.py [results.json] [-j N] [--only name,...]
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as base  # noqa: E402
fc, fm = base.fc, base.fm

L = 'sf://tbls_user:secret@127.0.0.1:$PORT$/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&protocol=http'
LM = 'sf://tbls_user:secret@127.0.0.1:$PORT$/MYDB/PUBLIC?account=myaccount&protocol=http'
HOSTED = 'sf://tbls_user:secret@myaccount.snowflakecomputing.com/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount'
AZF = {'FUNCTIONS_WORKER_RUNTIME': 'go', 'FUNCTIONS_EXTENSION_VERSION': '~4', 'AzureWebJobsStorage': 'x'}
AWSCFG = '{{W}}/home/.aws/config'
STEPS = ('out-json', 'out-config', 'doc', 'diff-own-doc', 'ls', 'lint-cfg')

# (name, scenario, dsn, env, https, extra files)
V = [
    # scenario families with detection on (run.py runs them with detection off)
    ('on_tpch_arrow', 'tpch_arrow.json', L, {}, None, {}),
    ('on_edge_json', 'edge_json.json', LM, {}, None, {}),
    ('on_chunks_json', 'chunks_json.json', L, {}, None, {}),
    ('on_chunks_arrow', 'chunks_arrow.json', L, {}, None, {}),
    ('on_gzip', 'gzip_answers.json', L, {}, None, {}),
    ('on_session_renew', 'session_renew.json', L, {}, None, {}),
    ('on_query_in_progress', 'query_in_progress.json', L, {}, None, {}),
    ('on_query_503', 'query_503_retry.json', L, {}, None, {}),
    ('on_query_404', 'err_query_404.json', L, {}, None, {}),
    ('on_err_login_failed', 'err_login_failed.json', L, {}, None, {}),
    ('on_err_login_500', 'err_login_500_retry.json', L + '&maxRetryCount=1', {}, None, {}),
    ('on_err_ddl_second', 'err_ddl_second_table.json', L, {}, None, {}),
    ('on_err_ping', 'err_ping.json', L, {}, None, {}),
    ('on_telemetry_disabled', 'telemetry_disabled.json', L, {}, None, {}),
    ('on_telemetry_close_errors', 'telemetry_and_close_errors.json', L + '&maxRetryCount=1', {}, None, {}),
    ('on_auth_oauth', 'auth_oauth.json',
     'sf://tbls_user@127.0.0.1:$PORT$/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&protocol=http&authenticator=oauth&token=oauth-access-token-123', {}, None, {}),
    ('on_auth_passcode', 'auth_passcode.json', L + '&authenticator=username_password_mfa&passcode=123456', {}, None, {}),
    ('on_dsn_params', 'dsn_params.json', L + '&warehouse=COMPUTE_WH&role=ANALYST&application=tbls_adv', {}, None, {}),
    ('on_conn_refused', None, 'sf://tbls_user:secret@127.0.0.1:1/DB/SCHEMA?account=myaccount&protocol=http&loginTimeout=1', {}, None, {}),
    ('on_https_telemetry', 'telemetry_and_close_errors.json', HOSTED + '&maxRetryCount=1', {}, 'trusted', {}),
    ('on_https_untrusted', 'tpch_json.json', HOSTED + '&loginTimeout=1', {}, 'untrusted', {}),
    # detector environments
    ('env_azure_function', 'tpch_json.json', L, dict(AZF), None, {}),
    ('env_azure_function_identity', 'tpch_json.json', L, dict(AZF, IDENTITY_HEADER='h', IDENTITY_ENDPOINT='http://127.0.0.1:1/token'), None, {}),
    ('env_cloud_run_job', 'tpch_json.json', L, {'CLOUD_RUN_JOB': 'j', 'CLOUD_RUN_EXECUTION': 'e'}, None, {}),
    ('env_lambda_github', 'err_login_failed.json', L, {'LAMBDA_TASK_ROOT': '/x', 'GITHUB_ACTIONS': 'true'}, None, {}),
    ('env_disable_false', 'tpch_json.json', L, {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'false'}, None, {}),
    ('env_disable_space', 'tpch_json.json', L, {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': ' true'}, None, {}),
    ('env_disable_mixed', 'tpch_json.json', L, {'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'tRuE'}, None, {}),
    ('env_shape_off', 'tpch_json.json', L, {'SF_TELEMETRY_DISABLE_CONNECTION_SHAPE': 'true'}, None, {}),
    ('env_csm_enabled', 'tpch_json.json', L, {'AWS_CSM_ENABLED': 'true', 'AWS_CSM_PORT': '1'}, None, {}),
    # AWS SDK configuration read by Go's detection
    ('aws_profile_missing', 'tpch_json.json', L, {'AWS_PROFILE': 'nope'}, None, {}),
    ('aws_config_malformed', 'tpch_json.json', L, {'AWS_CONFIG_FILE': AWSCFG}, None,
     {AWSCFG: '[default\nregion = = us-east-1\n\x00garbage\n'}),
    ('aws_config_is_dir', 'tpch_json.json', L, {'AWS_CONFIG_FILE': '{{W}}/home', 'AWS_SHARED_CREDENTIALS_FILE': '{{W}}/home'}, None, {}),
    ('aws_imds_disabled', 'tpch_json.json', L, {'AWS_EC2_METADATA_DISABLED': 'true'}, None, {}),
    ('aws_keys_no_region', 'tpch_json.json', L, {'AWS_ACCESS_KEY_ID': 'AKIDEXAMPLE', 'AWS_SECRET_ACCESS_KEY': 'x'}, None, {}),
    ('aws_bad_retry_mode', 'tpch_json.json', L, {'AWS_RETRY_MODE': 'bogus', 'AWS_REGION': 'us-east-1'}, None, {}),
    ('aws_credential_process_silent', 'tpch_json.json', L, {'AWS_CONFIG_FILE': AWSCFG, 'AWS_REGION': 'us-east-1'}, None,
     {AWSCFG: '[default]\ncredential_process = exit 1\n'}),
    # Go's detection runs this program (aws-sdk-go-v2 processcreds, its stderr goes to
    # os.Stderr); the front door runs no detection and no external program (ADR-019,
    # ADR-011). The program's stderr lines are left out and counted (PROC below); with the
    # kill switch Go does not run it either and the outputs are identical as they stand.
    ('aws_credential_process_stderr', 'tpch_json.json', L, {'AWS_CONFIG_FILE': AWSCFG, 'AWS_REGION': 'us-east-1'}, None,
     {AWSCFG: '[default]\ncredential_process = echo PROC-STDERR 1>&2; exit 1\n'}),
    ('aws_credential_process_stderr_off', 'tpch_json.json', L,
     {'AWS_CONFIG_FILE': AWSCFG, 'AWS_REGION': 'us-east-1', 'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'true'}, None,
     {AWSCFG: '[default]\ncredential_process = echo PROC-STDERR 1>&2; exit 1\n'}),
]
PROC = {'lines': 0}


def norm_proc(s):
    kept = [x for x in s.splitlines(True) if x != 'PROC-STDERR\n']
    PROC['lines'] += len(s.splitlines(True)) - len(kept)
    return base.norm(''.join(kept))


def cases():
    out = []
    for name, scen, dsn0, env, https, extra in V:
        port = fc.free_port()
        dsn = dsn0.replace('$PORT$', str(port))
        steps, files = fm.matrix(dsn)
        steps = [s for s in steps if s[0] in STEPS]
        files.update(extra)
        sp = os.path.join(base.FX, 'scenarios', scen) if scen else None
        nf = norm_proc if name == 'aws_credential_process_stderr' else base.norm
        out.append(fc.Case(name, steps, files, env, base.hook_for(sp, port, https), nf, 180))
    return out


if __name__ == '__main__':
    code = fc.run(cases(), sys.argv[1:])
    print('ADR-019 telemetry uploads left out: go=%(go)d rust=%(rust)d (declined steps, run by Go: '
          '%(fallback)d), Go telemetry log lines=%(go_log_lines)d' % base.TELEMETRY)
    print('ADR-019 platform detection: Go logins with a detected PLATFORM list: %(go_detected)d; '
          'front-door logins without ["disabled"]: %(rust_not_disabled)d' % base.PLATFORMS)
    print('ADR-019 platform detection: credential_process stderr lines (Go only) left out: %(lines)d' % PROC)
    sys.exit(1 if code or base.TELEMETRY['rust'] or base.PLATFORMS['rust_not_disabled'] else 0)
