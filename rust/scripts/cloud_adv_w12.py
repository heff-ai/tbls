#!/usr/bin/env python3
"""Wave 12 pre-lift adversarial sweep of the cloud drivers (bq, spanner, snowflake, databricks,
mongodb, dynamodb and their credential crates): Go `./tbls` vs the Rust front door on cases the
per-crate harnesses do not cover (unusual credential files, DSN options, proxies, offline error
paths; MongoDB and DynamoDB against the compose databases). Compares stdout, stderr, exit code
and written files through frontdoor_matrix.run_seq; normalizes only random ids, timestamps and
durations, and drops gosnowflake's platform-detection debug lines (ADR-019).

usage: python3 rust/scripts/cloud_adv_w12.py [prefix,prefix|-]   (J=jobs, OUT=rows.json)
needs: docker compose mongo (27017) and DynamoDB Local (18000, testdata/ddl/dynamodb.sh), openssl
"""
import json, os, sys, base64
sys.path.insert(0, '/home/user/tbls/rust/scripts')
import frontdoor_matrix as fm
from concurrent.futures import ThreadPoolExecutor

KEYPEM = open('/home/user/tbls/rust/crates/gcpauth/tests/fixtures/testkey.pem').read()
def J(d): return json.dumps(d)
SA = lambda **k: J(dict({"type": "service_account", "project_id": "p1", "private_key_id": "kid1",
                         "private_key": KEYPEM, "client_email": "sa@p1.iam.gserviceaccount.com",
                         "client_id": "1", "token_uri": "http://127.0.0.1:1/token"}, **k))
AU = lambda **k: J(dict({"type": "authorized_user", "client_id": "c", "client_secret": "s",
                         "refresh_token": "r", "token_uri": "http://127.0.0.1:1/token"}, **k))
EA = lambda **k: J(dict({"type": "external_account", "audience": "//iam.googleapis.com/x",
                         "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                         "token_url": "http://127.0.0.1:1/sts",
                         "credential_source": {"file": "{{W}}/subject"}}, **k))
MONGO = 'mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin'
DYN_ENV = {'AWS_ACCESS_KEY_ID': 'dummy', 'AWS_SECRET_ACCESS_KEY': 'dummy',
           'AWS_ENDPOINT_URL': 'http://localhost:18000'}

C = []  # (label, steps, files, env, timeout)
def out(dsn): return [('out-json', ['out', '-t', 'json', dsn])]
def full(dsn): return [('out-json', ['out', '-t', 'json', dsn]), ('out-md', ['out', '-t', 'md', dsn]),
                       ('ls', ['ls', '--dsn', dsn])]
def add(label, steps, files=None, env=None, timeout=120):
    C.append((label, steps, files or {}, env or {}, timeout))

# ---- BigQuery / Spanner credentials (offline: fail before the API) ----
for sch, base in (('bq', 'bq://p1/ds'), ('span', 'spanner://p1/i1/db1')):
    add(f'{sch}_creds_empty_obj', out(base + '?creds={{W}}/c.json'), {'{{W}}/c.json': '{}'})
    add(f'{sch}_creds_bom', out(base + '?creds={{W}}/c.json'), {'{{W}}/c.json': '﻿' + SA()})
    add(f'{sch}_creds_sa_refused', out(base + '?creds={{W}}/c.json'), {'{{W}}/c.json': SA()})
    add(f'{sch}_creds_au_refused', out(base + '?creds={{W}}/c.json'), {'{{W}}/c.json': AU()})
    add(f'{sch}_creds_ea_missing_subject', out(base + '?creds={{W}}/c.json'), {'{{W}}/c.json': EA()})
    add(f'{sch}_creds_ea_refused', out(base + '?creds={{W}}/c.json'),
        {'{{W}}/c.json': EA(), '{{W}}/subject': 'tok'})
    add(f'{sch}_creds_param_empty', out(base + '?creds='))
    add(f'{sch}_creds_dir', out(base + '?creds={{W}}'))
    add(f'{sch}_gac_env_sa_badkey', out(base), {'{{W}}/c.json': SA(private_key="-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")},
        {'GOOGLE_APPLICATION_CREDENTIALS': '{{W}}/c.json'})
    add(f'{sch}_gac_json_env', out(base), {}, {'GOOGLE_APPLICATION_CREDENTIALS_JSON': AU()})
    add(f'{sch}_creds_double', out(base + '?creds={{W}}/a.json&creds={{W}}/c.json'), {'{{W}}/c.json': AU(), '{{W}}/a.json': '{'})
    add(f'{sch}_creds_unknown_type', out(base + '?creds={{W}}/c.json'), {'{{W}}/c.json': '{"type":"weird"}'})
    add(f'{sch}_impersonate_env_au', out(base + '?creds={{W}}/c.json'), {'{{W}}/c.json': AU()},
        {'GOOGLE_IMPERSONATE_SERVICE_ACCOUNT': 't@p1.iam.gserviceaccount.com'})
add('bq_scheme_bigquery', out('bigquery://p1/ds?creds={{W}}/c.json'), {'{{W}}/c.json': '{}'})
add('bq_extra_path', out('bq://p1/ds/extra?creds={{W}}/c.json'), {'{{W}}/c.json': '{}'})
add('bq_escaped_project', out('bq://p%201/ds?creds={{W}}/c.json'), {'{{W}}/c.json': '{}'})
add('span_scheme_short_extra', out('span://p1/i1/db1/x?creds={{W}}/c.json'), {'{{W}}/c.json': '{}'})
add('span_emulator_refused', out('spanner://p1/i1/db1'), {}, {'SPANNER_EMULATOR_HOST': '127.0.0.1:1'}, 90)

# ---- Snowflake (offline) ----
SF = 'snowflake://u:p@127.0.0.1:1/db/sch?account=a&protocol=http&loginTimeout=1'
for lab, d in [
    ('sf_refused', SF),
    ('sf_no_schema', 'snowflake://u:p@acct/db'),
    ('sf_bad_auth', 'snowflake://u:p@acct/db/sch?authenticator=bogus'),
    ('sf_login_timeout_abc', 'snowflake://u:p@acct/db/sch?loginTimeout=abc'),
    ('sf_jwt_bad_key', 'snowflake://u@acct/db/sch?authenticator=snowflake_jwt&privateKey=notbase64'),
    ('sf_oauth_no_token', 'snowflake://u:p@acct/db/sch?authenticator=oauth'),
    ('sf_empty_user', 'snowflake://:p@acct/db/sch'),
    ('sf_ocsp_fail_open_maybe', 'snowflake://u:p@acct/db/sch?ocspFailOpen=maybe'),
    ('sf_client_timeout_bad', 'snowflake://u:p@acct/db/sch?clientTimeout=1x'),
    ('sf_trace_refused', SF + '&tracing=debug'),
    ('sf_validate_false_refused', SF + '&validateDefaultParameters=false'),
    ('sf_privatelink_refused', 'snowflake://u:p@acct.privatelink/db/sch?protocol=http&host=127.0.0.1&port=1&loginTimeout=1'),
    ('sf_region_param', 'snowflake://u:p@acct/db/sch?region=us-west-2&protocol=http&host=127.0.0.1&port=1&loginTimeout=1'),
    ('sf_warehouse_role_refused', SF + '&warehouse=w&role=r&application=app1'),
    ('sf_mfa_no_passcode', SF + '&authenticator=username_password_mfa&passcodeInPassword=true'),
    ('sf_okta_bad_url', 'snowflake://u:p@acct/db/sch?authenticator=https%3A%2F%2Fexample.com%2Fnotokta'),
    ('sf_disable_ocsp_and_insecure', SF + '&disableOCSPChecks=true&insecureMode=true'),
    ('sf_port_nonnum', 'snowflake://u:p@acct:abc/db/sch'),
    ('sf_upper_scheme', 'SNOWFLAKE://u:p@127.0.0.1:1/db/sch?account=a&protocol=http&loginTimeout=1'),
]:
    add(lab, out(d), timeout=90)

# ---- Databricks (offline) ----
DB = 'databricks://token:abc@127.0.0.1:1/sql/1.0/warehouses/x?catalog=c&schema=s'
for lab, d in [
    ('dbx_refused', DB),
    ('dbx_no_token', 'databricks://127.0.0.1:1/sql/1.0/warehouses/x?catalog=c&schema=s'),
    ('dbx_no_path', 'databricks://token:abc@127.0.0.1:1?catalog=c'),
    ('dbx_timeout_abc', DB + '&timeout=abc'),
    ('dbx_maxrows_neg', DB + '&maxRows=-1'),
    ('dbx_empty_catalog', 'databricks://token:abc@127.0.0.1:1/sql/1.0/warehouses/x?catalog='),
    ('dbx_bad_port', 'databricks://token:abc@127.0.0.1:99999/sql/1.0/warehouses/x'),
    ('dbx_ipv6', 'databricks://token:abc@[::1]:1/sql/1.0/warehouses/x?catalog=c&schema=s'),
    ('dbx_m2m_refused', 'databricks://127.0.0.1:1/sql/1.0/warehouses/x?catalog=c&schema=s&client_id=a&client_secret=b'),
    ('dbx_user_not_token', 'databricks://bob:abc@127.0.0.1:1/sql/1.0/warehouses/x?catalog=c&schema=s'),
]:
    add(lab, out(d), timeout=180)

# ---- MongoDB (compose mongo) ----
for lab, q in [
    ('readpref_secpref', '&readPreference=secondaryPreferred'),
    ('appname', '&appName=tbls-adv'),
    ('compress_all', '&compressors=zstd,zlib,snappy&zlibCompressionLevel=9'),
    ('direct', '&directConnection=true'),
    ('retryreads_false', '&retryReads=false&retryWrites=false'),
    ('pool1', '&maxPoolSize=1&minPoolSize=0'),
    ('wmaj', '&w=majority&journal=true&wtimeoutMS=1000'),
    ('readconcern', '&readConcernLevel=local'),
    ('hb', '&heartbeatFrequencyMS=500&localThresholdMS=0'),
    ('scram1', '&authMechanism=SCRAM-SHA-1'),
    ('scram256', '&authMechanism=SCRAM-SHA-256'),
    ('plain_fail', '&authMechanism=PLAIN'),
    ('gssapi', '&authMechanism=GSSAPI'),
    ('readpref_bogus', '&readPreference=bogus'),
    ('journal_maybe', '&journal=maybe'),
    ('compress_unknown', '&compressors=foo'),
    ('pool_neg', '&maxPoolSize=-1'),
    ('sst_abc', '&serverSelectionTimeoutMS=abc'),
    ('ssl_tls_conflict', '&ssl=true&tls=false'),
    ('rs_absent', '&replicaSet=nope&serverSelectionTimeoutMS=800'),
    ('direct_rs', '&directConnection=true&replicaSet=rs0'),
    ('lb', '&loadBalanced=true&serverSelectionTimeoutMS=800'),
    ('sample1', '&sampleSize=1'),
    ('multitype', '&multipleFieldType=true'),
    ('sample_bad', '&sampleSize=x&multipleFieldType=maybe'),
    ('upper_opt', '&ReadPreference=primary&APPNAME=x'),
    ('dup_opt', '&appName=a&appName=b'),
    ('tag_sets', '&readPreference=nearest&readPreferenceTags=dc:ny&readPreferenceTags='),
    ('maxstaleness', '&readPreference=secondary&maxStalenessSeconds=10'),
    ('timeoutms', '&timeoutMS=5000'),
]:
    add('mongo_' + lab, full(MONGO + q), timeout=90)
for lab, d in [
    ('mongo_wrong_pw', 'mongodb://mongoadmin:wrong@localhost:27017/test?authSource=admin'),
    ('mongo_no_db', 'mongodb://mongoadmin:secret@localhost:27017/?authSource=admin'),
    ('mongo_no_db_slash', 'mongodb://mongoadmin:secret@localhost:27017'),
    ('mongo_empty_db', 'mongodb://mongoadmin:secret@localhost:27017/nosuchdb?authSource=admin'),
    ('mongo_scheme_short', 'mongo://mongoadmin:secret@localhost:27017/test?authSource=admin'),
    ('mongo_two_hosts_direct', 'mongodb://mongoadmin:secret@localhost:27017,localhost:27018/test?authSource=admin&directConnection=true'),
    ('mongo_pct_user', 'mongodb://mongo%61dmin:secret@localhost:27017/test?authSource=admin'),
    ('mongo_ipv4', 'mongodb://mongoadmin:secret@127.0.0.1:27017/test?authSource=admin'),
    ('mongo_srv_bad', 'mongodb+srv://mongoadmin:secret@localhost/test'),
    ('mongo_refused', 'mongodb://127.0.0.1:1/test?serverSelectionTimeoutMS=500'),
    ('mongo_db_dot', 'mongodb://mongoadmin:secret@localhost:27017/te.st?authSource=admin'),
    ('mongo_path_two', 'mongodb://mongoadmin:secret@localhost:27017/test/x?authSource=admin'),
    ('mongo_authsource_empty', 'mongodb://mongoadmin:secret@localhost:27017/test?authSource='),
]:
    add(lab, full(d), timeout=90)

import subprocess, tempfile
K = tempfile.mkdtemp(prefix='w12keys-') + '/'
import atexit, shutil
atexit.register(shutil.rmtree, K, True)
for pk, trad in (('ck3p8.pem', False), ('ck3.pem', True)):
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
                    '-pkeyopt', 'rsa_keygen_primes:3', '-out', K + 'k.pem'], check=True, capture_output=True)
    if trad:
        subprocess.run(['openssl', 'rsa', '-in', K + 'k.pem', '-traditional', '-out', K + 'k.pem'], check=True, capture_output=True)
    subprocess.run(['openssl', 'req', '-x509', '-key', K + 'k.pem', '-subj', '/CN=c', '-days', '1', '-out', K + 'c.pem'], check=True, capture_output=True)
    open(K + pk, 'w').write(open(K + 'c.pem').read() + open(K + 'k.pem').read())
for lab, f in (('pkcs1', 'ck3.pem'), ('pkcs8', 'ck3p8.pem')):
    add('mongo_multiprime_' + lab, out('mongodb://127.0.0.1:1/test?tls=true&tlsCertificateKeyFile=' + K + f + '&serverSelectionTimeoutMS=300'), timeout=60)

# ---- DynamoDB (DynamoDB Local) ----
for lab, d, env in [
    ('dyn_base', 'dynamodb://ap-northeast-1', {}),
    ('dyn_scheme_short', 'dynamo://ap-northeast-1', {}),
    ('dyn_creds_in_dsn', 'dynamodb://ap-northeast-1?aws_access_key_id=dummy', {'AWS_ACCESS_KEY_ID': None}),
    ('dyn_region_env_only', 'dynamodb://', {'AWS_REGION': 'ap-northeast-1'}),
    ('dyn_no_region', 'dynamodb://', {}),
    ('dyn_endpoint_service_env', 'dynamodb://ap-northeast-1', {'AWS_ENDPOINT_URL': None, 'AWS_ENDPOINT_URL_DYNAMODB': 'http://localhost:18000'}),
    ('dyn_retry_adaptive', 'dynamodb://ap-northeast-1', {'AWS_RETRY_MODE': 'adaptive', 'AWS_MAX_ATTEMPTS': '2'}),
    ('dyn_retry_bogus', 'dynamodb://ap-northeast-1', {'AWS_RETRY_MODE': 'bogus'}),
    ('dyn_max_attempts_bad', 'dynamodb://ap-northeast-1', {'AWS_MAX_ATTEMPTS': 'x'}),
    ('dyn_profile_missing', 'dynamodb://ap-northeast-1', {'AWS_PROFILE': 'nope'}),
    ('dyn_profile_cfg', 'dynamodb://ap-northeast-1', {'AWS_PROFILE': 'p', 'AWS_CONFIG_FILE': '{{W}}/cfg',
                                                       'AWS_ACCESS_KEY_ID': None, 'AWS_SECRET_ACCESS_KEY': None}),
    ('dyn_profile_endpoint', 'dynamodb://ap-northeast-1', {'AWS_PROFILE': 'p', 'AWS_CONFIG_FILE': '{{W}}/cfg', 'AWS_ENDPOINT_URL': None}),
    ('dyn_ignore_cfg_endpoint', 'dynamodb://ap-northeast-1', {'AWS_PROFILE': 'p', 'AWS_CONFIG_FILE': '{{W}}/cfg', 'AWS_IGNORE_CONFIGURED_ENDPOINT_URLS': 'true', 'AWS_ENDPOINT_URL': None}),
    ('dyn_fips_with_endpoint', 'dynamodb://ap-northeast-1', {'AWS_USE_FIPS_ENDPOINT': 'true'}),
    ('dyn_dualstack_bad', 'dynamodb://ap-northeast-1', {'AWS_USE_DUALSTACK_ENDPOINT': 'maybe'}),
    ('dyn_ca_missing', 'dynamodb://ap-northeast-1', {'AWS_CA_BUNDLE': '{{W}}/none.pem'}),
    ('dyn_session_token', 'dynamodb://ap-northeast-1', {'AWS_SESSION_TOKEN': 'st'}),
    ('dyn_endpoint_trailing', 'dynamodb://ap-northeast-1', {'AWS_ENDPOINT_URL': 'http://localhost:18000/'}),
    ('dyn_endpoint_refused', 'dynamodb://ap-northeast-1', {'AWS_ENDPOINT_URL': 'http://127.0.0.1:1', 'AWS_MAX_ATTEMPTS': '1'}),
    ('dyn_shared_creds_file', 'dynamodb://ap-northeast-1', {'AWS_SHARED_CREDENTIALS_FILE': '{{W}}/creds', 'AWS_PROFILE': 'p2',
                                                             'AWS_ACCESS_KEY_ID': None, 'AWS_SECRET_ACCESS_KEY': None, 'AWS_CONFIG_FILE': '{{W}}/cfg'}),
]:
    e = dict(DYN_ENV); e.update(env)
    e = {k: v for k, v in e.items() if v is not None}
    files = {'{{W}}/cfg': '[profile p]\naws_access_key_id = dummy\naws_secret_access_key = dummy\nregion = ap-northeast-1\nendpoint_url = http://localhost:18000\n[profile p2]\nregion = ap-northeast-1\nendpoint_url = http://localhost:18000\n',
             '{{W}}/creds': '[p2]\naws_access_key_id = dummy\naws_secret_access_key = dummy\n'}
    add(lab, full(d), files, e, 90)

import re
REQ_ID = re.compile(r'requestID = "1\.[0-9a-f]{16}\.')
LSID = re.compile(r'lsid: \{id: \{\$binary: \{base64: "[^"]*"')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
TIME = re.compile(r'time=\S+')
AFTER = re.compile(r'failed after \S+ milliseconds')
add('x_sf_tokenaccessor', out('snowflake://u:p@127.0.0.1:1/db/sch?account=a&protocol=http&authenticator=tokenaccessor&loginTimeout=1'), timeout=60)
add('x_span_proxy_refused', out('spanner://p1/i1/db1?creds={{W}}/c.json'), {'{{W}}/c.json': AU()}, {'HTTPS_PROXY': 'http://127.0.0.1:1'}, 150)
add('x_span_proxy_bad', out('spanner://p1/i1/db1?creds={{W}}/c.json'), {'{{W}}/c.json': AU()}, {'HTTPS_PROXY': 'http://[::1'}, 150)
add('x_bq_proxy_refused', out('bq://p1/ds?creds={{W}}/c.json'), {'{{W}}/c.json': AU(token_uri='https://oauth2.googleapis.com/token')}, {'HTTPS_PROXY': 'http://127.0.0.1:1'}, 150)

RECV = re.compile(r'received after \S+ ')
def norm(s):
    # ADR-019: no cloud platform detection in the port (gosnowflake debug lines dropped)
    s = ''.join(l for l in s.splitlines(True) if 'platform_detection.go' not in l)
    s = s.replace('/home/user/tbls/rust/app/target/debug', '<bindir>').replace('directory: /home/user/tbls"', 'directory: <bindir>"')
    s = RECV.sub('received after D ', s)
    s = re.sub(r'RequestID: [A-Z0-9]{52}', 'RequestID: <id>', s)
    s = LSID.sub('lsid:<id>', REQ_ID.sub('requestID = "1.<rand>.', s))
    return AFTER.sub('failed after <d> milliseconds', TIME.sub('time=<t>', UUID.sub('<uuid>', s)))
only = sys.argv[1].split(',') if len(sys.argv) > 1 and sys.argv[1] != '-' else None
cases = [c for c in C if not only or any(c[0].startswith(o) for o in only)]
def one(c):
    lab, steps, files, env, to = c
    g = fm.run_seq(fm.GO, steps, files, env, norm, timeout=to)
    r = fm.run_seq(fm.RUST, steps, files, env, norm, timeout=to)
    return lab, g, r
tot = {'identical': 0, 'declined': 0, 'mismatch': 0}; rows = []
with ThreadPoolExecutor(int(os.environ.get('J', '6'))) as ex:
    for lab, g, r in ex.map(one, cases):
        t = fm.report(lab, g, r, rows)
        print('%-40s %s go_code=%s' % (lab, t, [g[s]['code'] for s in g]), flush=True)
        for k in t: tot[k] += t[k]
print('TOTAL cases=%d steps=%d %s' % (len(cases), sum(tot.values()), tot))
if os.environ.get('OUT'):
    json.dump(rows, open(os.environ['OUT'], 'w'), indent=1)
sys.exit(1 if tot['mismatch'] else 0)
