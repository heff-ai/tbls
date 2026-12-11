#!/usr/bin/env python3
"""Differential proof for the authenticators, credential cache, DSN proxy and body-read
paths added on 2026-12-10: the Go probe (tbls' datasource.Analyze with gosnowflake v2.4.0,
tests/fixtures/generator/probe_main.go.txt, built with tbls' release tags) vs this crate's
`examples/analyze` (same code path the front door runs), each against a fresh scripted
endpoint (`examples/mock`), optionally behind the CONNECT proxy + TLS terminator of
rust/scripts/tlsfront.go.txt (trusted test CA), with a private HOME per run.

Compared: the error text or the schema JSON, stderr (time stamps and durations
normalized), every request the endpoint saw (UUIDs, clock times, the executable path, AWS
SigV4 date and signature normalized; both signatures are verified here first), and the
files of the credential cache directory (contents and modes).

usage: probe_auth.py [--only a,b] [--list]
env:   PROBE (Go probe binary), TLSFRONT (tlsfront binary)
"""
import base64, copy, hashlib, hmac, json, os, re, shutil, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import adr019  # noqa: E402
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
FX = os.path.join(CRATE, 'tests/fixtures')
SCRATCH = '/tmp/claude-0/s/471792556918/scratchpad'
PROBE = os.environ.get('PROBE', SCRATCH + '/probes/drivers-snowflake-rs/probe')
RUST = os.path.join(CRATE, 'target/debug/examples/analyze')
MOCK = os.path.join(CRATE, 'target/debug/examples/mock')
TLSFRONT = os.environ.get('TLSFRONT', SCRATCH + '/fdx/tlsfront/tlsfront')
# tests/fixtures/generator/ocspfront.go.txt, built (see its header)
OCSPFRONT = os.environ.get('OCSPFRONT', SCRATCH + '/fdx/ocspfront/ocspfront')

BASE = json.load(open(os.path.join(FX, 'scenarios/empty_schema.json')))
LOGIN_OK = BASE['logins'][0]


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def jwt(claims, header=None):
    h = header or {'alg': 'RS256', 'typ': 'JWT'}
    return '%s.%s.%s' % (b64u(json.dumps(h).encode()), b64u(json.dumps(claims).encode()), b64u(b'sig'))


def login_with(**data):
    lg = copy.deepcopy(LOGIN_OK)
    lg['body']['data'].update(data)
    return lg


def login_fail(code, msg='login failed'):
    return {'body': {'code': code, 'data': None, 'message': msg, 'success': False}}


def scen(**kw):
    s = copy.deepcopy(BASE)
    s.update(kw)
    return s


def cache_key(tt, **fields):
    j = json.dumps(dict(sorted(fields.items())), separators=(',', ':'), ensure_ascii=False)
    return 'SnowflakeTokenCache.v2.%s.%s' % (tt, hashlib.sha256(j.encode()).hexdigest())


HTTP = 'sf://tbls_user:secret@127.0.0.1:$PORT$/MYDB/EMPTY?account=myaccount&protocol=http'
HTTPS = 'sf://tbls_user:secret@myaccount.snowflakecomputing.com/MYDB/EMPTY?account=myaccount'
TOK = '$BASE$/oauth/token'
OCC = HTTP + '&authenticator=OAUTH_CLIENT_CREDENTIALS&oauthClientId=cid&oauthClientSecret=s%2Fc&oauthTokenRequestUrl=http%3A%2F%2F127.0.0.1%3A$PORT$%2Foauth%2Ftoken&role=ANALYST'
TOKEN_OK = {'body': {'access_token': 'AT-1', 'token_type': 'Bearer', 'expires_in': 600}}
MFA = HTTP + '&authenticator=USERNAME_PASSWORD_MFA&passcode=123456&clientRequestMfaToken=true'
def MFA_KEY(port):
    return cache_key('MfaToken', snowflake='127.0.0.1:%d' % port, username='tbls_user')

SUB_ISS = jwt({'sub': 'svc', 'iss': 'https://issuer.example.com', 'aud': 'snowflakecomputing.com'})

OKTA = HTTP + '&authenticator=https%3A%2F%2Fmyorg.okta.com'
OKTA_BASE = 'https://myorg.okta.com'


def okta_scen(step1=None, authn=None, sso=None, logins=None):
    s1 = step1 or {'body': {'code': None, 'success': True, 'message': None,
                            'data': {'tokenUrl': OKTA_BASE + '/api/v1/authn', 'ssoUrl': OKTA_BASE + '/app/snowflake/sso/saml'}}}
    a = authn or {'body': {'expiresAt': '2026-12-10T00:00:00.000Z', 'status': 'SUCCESS', 'sessionToken': 'ST-1', 'cookieToken': 'CT-1'}}
    form = sso or {'content_type': 'text/html', 'body_text': '<html><body><form method="post" action="http&#x3a;&#x2f;&#x2f;127.0.0.1&#x3a;$PORTNUM$&#x2f;fed&#x2f;login"><input name="SAMLResponse" value="PHNhbWw+"/></form></body></html>'}
    return scen(posts={'/session/authenticator-request': [s1], '/api/v1/authn': [a]},
                gets={'/app/snowflake/sso/saml': [form]},
                **({'logins': logins} if logins else {}))


AWS_ENV = {'AWS_ACCESS_KEY_ID': 'AKIDEXAMPLE', 'AWS_SECRET_ACCESS_KEY': 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
           'AWS_SESSION_TOKEN': 'sess/tok+en=', 'AWS_REGION': 'us-west-2',
           'AWS_CONFIG_FILE': '/nonexistent/aws-config', 'AWS_SHARED_CREDENTIALS_FILE': '/nonexistent/aws-creds',
           'AWS_EC2_METADATA_DISABLED': 'true'}
WIF = HTTPS + '&authenticator=WORKLOAD_IDENTITY'

CH = json.load(open(os.path.join(FX, 'scenarios/chunks_json.json')))
CH_DSN = 'sf://tbls_user:secret@127.0.0.1:$PORT$/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&protocol=http'


def ch(**gets):
    s = copy.deepcopy(CH)
    for k, v in gets.items():
        s['gets']['/chunks/json/' + k] = v
    return s


def version_as(typ, value, **meta):
    """chunks_json with CURRENT_VERSION() answered as a column of another type."""
    s = copy.deepcopy(CH)
    for q in s['queries']:
        if q['sql'].startswith('SELECT CURRENT_VERSION'):
            d = q['responses'][0]['body']['data']
            d['rowtype'][0]['type'] = typ
            d['rowtype'][0].update(meta)
            d['rowset'] = [[value]]
    return s


OC = HTTPS + '&loginTimeout=10&ocspFailOpen='


def ocsp_case(name, mode, **o):
    """An OCSP case over HTTPS with ocspFront (`o`: leaf, inter, cache modes, env, seed,
    log_set) in fail-open (`mode` 'open') or fail-closed mode ('closed'; 'env': the
    SF_DISABLE_OCSP_CHECKS opt-in, no DSN parameter)."""
    dsn = OC + {'open': 'true', 'closed': 'false'}[mode] if mode != 'env' else HTTPS + '&loginTimeout=10'
    return dict(name=name, dsn=dsn, scenario=scen(), https='ocsp', ocsp=o)


CR = HTTPS + '&loginTimeout=10&certRevocationCheckMode='


def crl_case(name, mode, extra='', **o):
    """A CRL case over HTTPS with ocspfront (`o`: crlleaf, crlinter, short) in
    certRevocationCheckMode `mode` (ENABLED/ADVISORY), with more DSN parameters `extra`."""
    return dict(name=name, dsn=CR + mode + extra, scenario=scen(), https='ocsp',
                ocsp=dict(o, leaf=o.get('leaf', 'none'), inter=o.get('inter', 'none')))


def seed(entries):
    """A cache file with `entries` {cert name: age in seconds} (responses are taken from a
    first run's cache server: the 'good' cache mode writes them, so seeds use stand-ins)."""
    def make(keys):
        now = int(time.time())
        return json.dumps({keys[n]: [now - age, resp] for n, (age, resp) in entries.items()}, separators=(',', ':'))
    return make


CHA = json.load(open(os.path.join(FX, 'scenarios/chunks_arrow.json')))
CHA_D0 = base64.b64decode(CHA['gets']['/chunks/arrow/data_0'][0]['body_b64'])


def cha(cut=None, keep=None, comment_type=None, inline=True, prefetch=None):
    """chunks_arrow with chunk data_0 cut after `cut` bytes (the body read then fails) or
    ending cleanly after `keep` bytes; the tables query's COMMENT typed `comment_type`;
    without the inline Arrow part; CLIENT_PREFETCH_THREADS = `prefetch`."""
    s = copy.deepcopy(CHA)
    r = s['gets']['/chunks/arrow/data_0'][0]
    if cut is not None:
        r['cut'] = cut
    if keep is not None:
        r['body_b64'] = base64.b64encode(CHA_D0[:keep]).decode()
    for q in s['queries']:
        d = q['responses'][0]['body']['data']
        if q['sql'].startswith('SELECT table_name'):
            if comment_type:
                d['rowtype'][2]['type'] = comment_type
            if not inline:
                d.pop('rowsetBase64', None)
    if prefetch is not None:
        for part in [lg['body']['data'] for lg in s['logins']] + [q['responses'][0]['body']['data'] for q in s['queries']]:
            for prm in part.get('parameters') or []:
                if prm['name'] == 'CLIENT_PREFETCH_THREADS':
                    prm['value'] = prefetch
    return s


ARROW_TYPES = json.load(open(os.path.join(FX, 'scenarios/arrow_types.json')))


def version_arrow(name):
    """chunks_json with CURRENT_VERSION() answered in Arrow with one typed column (streams by
    arrow-go: tests/fixtures/generator/gen_arrow_types.go.txt)."""
    a = ARROW_TYPES[name]
    s = copy.deepcopy(CH)
    for q in s['queries']:
        if q['sql'].startswith('SELECT CURRENT_VERSION'):
            d = q['responses'][0]['body']['data']
            d['rowtype'][0]['type'] = a['type']
            d['rowtype'][0]['scale'] = a['scale']
            d['queryResultFormat'] = 'arrow'
            d.pop('rowset', None)
            d['rowsetBase64'] = a['b64']
    return s


def tables_as(types):
    """chunks_json with the tables query's columns typed differently."""
    s = copy.deepcopy(CH)
    for q in s['queries']:
        if q['sql'].startswith('SELECT table_name'):
            for c, t in zip(q['responses'][0]['body']['data']['rowtype'], types):
                c['type'] = t
    return s


CASES = [
    # OAUTH_CLIENT_CREDENTIALS
    dict(name='occ_ok', dsn=OCC, scenario=scen(posts={'/oauth/token': [TOKEN_OK]})),
    dict(name='occ_header_then_params', dsn=OCC, scenario=scen(posts={'/oauth/token': [
        {'status': 401, 'body': {'error': 'invalid_client'}}, TOKEN_OK]})),
    dict(name='occ_error_code', dsn=OCC, scenario=scen(posts={'/oauth/token': [
        {'status': 400, 'body': {'error': 'invalid_client', 'error_description': 'bad "secret"', 'error_uri': 'https://idp/e'}}]})),
    dict(name='occ_text_500', dsn=OCC, scenario=scen(posts={'/oauth/token': [
        {'status': 500, 'content_type': 'text/plain', 'body_text': 'oops'}]})),
    dict(name='occ_no_access_token', dsn=OCC, scenario=scen(posts={'/oauth/token': [{'body': {'token_type': 'x'}}]})),
    dict(name='occ_bad_json', dsn=OCC, scenario=scen(posts={'/oauth/token': [{'body_text': '{x'}]})),
    dict(name='occ_type_error', dsn=OCC, scenario=scen(posts={'/oauth/token': [{'body': {'access_token': 5}}]})),
    dict(name='occ_form', dsn=OCC, scenario=scen(posts={'/oauth/token': [
        {'content_type': 'application/x-www-form-urlencoded; charset=utf-8', 'body_text': 'access_token=AT%2F2&token_type=bearer'}]})),
    dict(name='occ_form_bad', dsn=OCC, scenario=scen(posts={'/oauth/token': [
        {'content_type': 'text/plain', 'body_text': 'access_token=a;b'}]})),
    dict(name='occ_scope', dsn=OCC + '&oauthScope=session%3Arole%3AR1+%20x', scenario=scen(posts={'/oauth/token': [TOKEN_OK]})),
    dict(name='occ_truncated', dsn=OCC, scenario=scen(posts={'/oauth/token': [{'body': {'access_token': 'A'}, 'truncate': 5}]})),
    dict(name='occ_refused', dsn=HTTP + '&authenticator=OAUTH_CLIENT_CREDENTIALS&oauthClientId=cid&oauthClientSecret=sec&oauthTokenRequestUrl=http%3A%2F%2F127.0.0.1%3A1%2Ft',
         scenario=scen()),
    dict(name='occ_no_token_url', dsn=HTTP + '&authenticator=OAUTH_CLIENT_CREDENTIALS&oauthClientId=cid&oauthClientSecret=sec', scenario=scen()),
    dict(name='occ_store', dsn=OCC + '&clientStoreTemporaryCredential=true', scenario=scen(posts={'/oauth/token': [TOKEN_OK]})),
    dict(name='occ_refresh_code', dsn=OCC + '&clientStoreTemporaryCredential=true',
         scenario=scen(logins=[login_fail('390318', 'expired'), LOGIN_OK], posts={'/oauth/token': [TOKEN_OK, {'body': {'access_token': 'AT-2'}}]})),
    dict(name='occ_login_fail_store', dsn=OCC + '&clientStoreTemporaryCredential=true',
         scenario=scen(logins=[login_fail('390100', 'nope')], posts={'/oauth/token': [TOKEN_OK]})),
    # MFA token cache (file cache on Linux)
    dict(name='mfa_cache', dsn=MFA, scenario=scen(logins=[login_with(mfaToken='MFA-1')])),
    dict(name='mfa_cache_preset', dsn=MFA, scenario=scen(logins=[login_with(mfaToken='MFA-2')]),
         cache=lambda port: {'credential_cache_v2.json': json.dumps({'tokens': {MFA_KEY(port): 'MFA-0', 'other': 1.5e-07}, 'z': [True, None, 'a<b']})}),
    dict(name='mfa_cache_bad_json', dsn=MFA, scenario=scen(logins=[login_with(mfaToken='MFA-3')]),
         cache={'credential_cache_v2.json': '{"tokens":'}),
    dict(name='mfa_login_fails', dsn=MFA, scenario=scen(logins=[login_fail('394507', 'bad passcode')]),
         cache=lambda port: {'credential_cache_v2.json': json.dumps({'tokens': {MFA_KEY(port): 'MFA-0'}})}),
    dict(name='mfa_dir_perms', dsn=MFA, scenario=scen(logins=[login_with(mfaToken='MFA-4')]), cache={}, cache_mode=0o755),
    dict(name='mfa_no_cache_request', dsn=HTTP + '&authenticator=USERNAME_PASSWORD_MFA&passcodeInPassword=true',
         scenario=scen(logins=[login_with(mfaToken='MFA-5')])),
    dict(name='mfa_custom_dir', dsn=MFA, scenario=scen(logins=[login_with(mfaToken='MFA-6')]),
         env={'SF_TEMPORARY_CREDENTIAL_CACHE_DIR': '$HOME$/custom', 'SF_TEMPORARY_CREDENTIAL_CACHE_FILE_NAME': 'c.json'}, mkdirs=['custom']),
    dict(name='store_id_token', dsn=HTTP + '&clientStoreTemporaryCredential=true',
         scenario=scen(logins=[login_with(idToken='ID-1')])),
    dict(name='refresh_code_password', dsn=HTTP, scenario=scen(logins=[login_fail('390303', 'invalid token'), LOGIN_OK])),
    dict(name='refresh_code_password_twice', dsn=HTTP, scenario=scen(logins=[login_fail('390303', 'invalid token')])),
    # native Okta (IdP over HTTPS through the test proxy)
    dict(name='okta_ok', dsn=OKTA, https='trusted', scenario=okta_scen()),
    dict(name='okta_cookie_token', dsn=OKTA, https='trusted', scenario=okta_scen(authn={'body': {'cookieToken': 'CT-9'}})),
    dict(name='okta_url_mismatch', dsn=OKTA, https='trusted', scenario=okta_scen(step1={'body': {'success': True, 'data': {
        'tokenUrl': 'https://evil.example.com/api/v1/authn', 'ssoUrl': OKTA_BASE + '/sso'}}})),
    dict(name='okta_step1_fail', dsn=OKTA, https='trusted', scenario=okta_scen(step1={'body': {'success': False, 'code': '390100', 'message': 'no'}})),
    dict(name='okta_step1_500', dsn=OKTA + '&loginTimeout=2', https='trusted', scenario=okta_scen(step1={'status': 400, 'body_text': 'x'})),
    dict(name='okta_authn_401', dsn=OKTA, https='trusted', scenario=okta_scen(authn={'status': 401, 'body': {'errorCode': 'E0000004'}})),
    dict(name='okta_sso_404', dsn=OKTA, https='trusted', scenario=okta_scen(sso={'status': 404, 'body_text': 'nf'})),
    dict(name='okta_no_form', dsn=OKTA, https='trusted', scenario=okta_scen(sso={'content_type': 'text/html', 'body_text': '<p>hi</p>'})),
    dict(name='okta_sso_mismatch', dsn=OKTA, https='trusted', scenario=okta_scen(sso={'content_type': 'text/html',
         'body_text': '<form action="https://other.example.com/fed">'})),
    dict(name='okta_disable_check', dsn=OKTA + '&disableSamlURLCheck=true', https='trusted', scenario=okta_scen(sso={'content_type': 'text/html',
         'body_text': '<form action="https://other.example.com/fed">'})),
    dict(name='okta_untrusted', dsn=OKTA + '&loginTimeout=2', https='untrusted', scenario=okta_scen()),
    # WORKLOAD_IDENTITY
    dict(name='wif_oidc', dsn=WIF + '&workloadIdentityProvider=OIDC&token=' + SUB_ISS, https='trusted', scenario=scen()),
    dict(name='wif_oidc_lower', dsn=WIF + '&workloadIdentityProvider=oidc&token=' + SUB_ISS, https='trusted', scenario=scen()),
    dict(name='wif_oidc_bad', dsn=WIF + '&workloadIdentityProvider=OIDC&token=abc', https='trusted', scenario=scen()),
    dict(name='wif_oidc_b64', dsn=WIF + '&workloadIdentityProvider=OIDC&token=a*b.c.d', https='trusted', scenario=scen()),
    dict(name='wif_oidc_no_alg', dsn=WIF + '&workloadIdentityProvider=OIDC&token=' + jwt({'sub': 'a', 'iss': 'b'}, {'typ': 'JWT'}), https='trusted', scenario=scen()),
    dict(name='wif_oidc_no_sub', dsn=WIF + '&workloadIdentityProvider=OIDC&token=' + jwt({'iss': 'b'}), https='trusted', scenario=scen()),
    dict(name='wif_oidc_sub_num', dsn=WIF + '&workloadIdentityProvider=OIDC&token=' + jwt({'iss': 'b', 'sub': 1}), https='trusted', scenario=scen()),
    dict(name='wif_oidc_empty_sub', dsn=WIF + '&workloadIdentityProvider=OIDC&token=' + jwt({'iss': 'b', 'sub': ''}), https='trusted', scenario=scen()),
    dict(name='wif_oidc_claims_array', dsn=WIF + '&workloadIdentityProvider=OIDC&token=' + b64u(b'{"alg":"RS256"}') + '.' + b64u(b'[1]') + '.c2ln', https='trusted', scenario=scen()),
    dict(name='wif_azure_functions', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://127.0.0.1:$PORT$/msi/token', 'IDENTITY_HEADER': 'hdr', 'MANAGED_IDENTITY_CLIENT_ID': 'mi&x'},
         scenario=scen(gets={'/msi/token': [{'body': {'access_token': SUB_ISS, 'expires_on': '1'}}]})),
    dict(name='wif_azure_resource', dsn=WIF + '&workloadIdentityProvider=AZURE&workloadIdentityEntraResource=api%3A%2F%2Fapp%26x%3Dy&workloadIdentityAzureClientId=cfg-id', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://localhost:$PORT$/msi/token', 'IDENTITY_HEADER': 'hdr'},
         scenario=scen(gets={'/msi/token': [{'body': {'access_token': SUB_ISS}}]})),
    dict(name='wif_azure_no_header', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://127.0.0.1:$PORT$/msi/token'}, scenario=scen()),
    dict(name='wif_azure_remote', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://metadata.example.com/token', 'IDENTITY_HEADER': 'h'}, scenario=scen()),
    dict(name='wif_azure_scheme', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'ftp://127.0.0.1/token', 'IDENTITY_HEADER': 'h'}, scenario=scen()),
    dict(name='wif_azure_no_token', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://127.0.0.1:$PORT$/msi/token', 'IDENTITY_HEADER': 'h'},
         scenario=scen(gets={'/msi/token': [{'status': 500, 'body': {'error': 'x'}}]})),
    dict(name='wif_azure_bad_json', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://127.0.0.1:$PORT$/msi/token', 'IDENTITY_HEADER': 'h'},
         scenario=scen(gets={'/msi/token': [{'body_text': 'not json'}]})),
    dict(name='wif_azure_bad_claims', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://127.0.0.1:$PORT$/msi/token', 'IDENTITY_HEADER': 'h'},
         scenario=scen(gets={'/msi/token': [{'body': {'access_token': 'x.y'}}]})),
    dict(name='wif_azure_refused', dsn=WIF + '&workloadIdentityProvider=AZURE', https='trusted',
         env={'IDENTITY_ENDPOINT': 'http://127.0.0.1:1/msi/token', 'IDENTITY_HEADER': 'h'}, scenario=scen()),
    dict(name='wif_gcp_no_metadata', dsn=WIF + '&workloadIdentityProvider=GCP', https='trusted', scenario=scen()),
    dict(name='wif_aws', dsn=WIF + '&workloadIdentityProvider=AWS', https='trusted', env=AWS_ENV, scenario=scen()),
    # SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES widens the WIF host allowlist
    dict(name='wif_host_suffix_env', dsn='sf://tbls_user:secret@myaccount.example.com:443/MYDB/EMPTY?account=myaccount&loginTimeout=10&authenticator=WORKLOAD_IDENTITY&workloadIdentityProvider=AWS',
         https='trusted', env=dict(AWS_ENV, SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES=' Example.COM. ,,'), scenario=scen()),
    dict(name='wif_host_suffix_env_other', dsn='sf://tbls_user:secret@myaccount.example.com:443/MYDB/EMPTY?account=myaccount&loginTimeout=10&authenticator=WORKLOAD_IDENTITY&workloadIdentityProvider=AWS',
         https='trusted', env=dict(AWS_ENV, SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES='other.com,ample.com'), scenario=scen()),
    dict(name='wif_host_suffix_env_blank', dsn='sf://tbls_user:secret@myaccount.example.com:443/MYDB/EMPTY?account=myaccount&loginTimeout=10&authenticator=WORKLOAD_IDENTITY&workloadIdentityProvider=AWS',
         https='trusted', env=dict(AWS_ENV, SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES='  '), scenario=scen()),
    dict(name='wif_aws_host', dsn=WIF + '&workloadIdentityProvider=AWS&workloadIdentityHost=sts.example.com%3A8443%2Fv%2F', https='trusted',
         env=AWS_ENV, scenario=scen()),
    dict(name='wif_aws_host_bad', dsn=WIF + '&workloadIdentityProvider=AWS&workloadIdentityHost=ftp%3A%2F%2Fx', https='trusted', env=AWS_ENV, scenario=scen()),
    dict(name='wif_aws_no_session_cn', dsn=WIF + '&workloadIdentityProvider=AWS', https='trusted',
         env=dict(AWS_ENV, AWS_SESSION_TOKEN='', AWS_REGION='cn-north-1'), scenario=scen()),
    dict(name='wif_aws_imds_region', dsn=WIF + '&workloadIdentityProvider=AWS', https='trusted',
         env=dict(AWS_ENV, AWS_REGION='', AWS_EC2_METADATA_DISABLED='', AWS_EC2_METADATA_SERVICE_ENDPOINT='http://127.0.0.1:$PORT$'),
         scenario=scen(posts={'/latest/api/token': [{'content_type': 'text/plain', 'body_text': 'imds-token',
                                                     'headers': [['X-Aws-Ec2-Metadata-Token-Ttl-Seconds', '21600']]}]},
                       gets={'/latest/dynamic/instance-identity/document': [{'body': {'region': 'eu-west-1', 'accountId': '1'}}]})),
    dict(name='wif_aws_no_creds', dsn=WIF + '&workloadIdentityProvider=AWS', https='trusted',
         env=dict(AWS_ENV, AWS_ACCESS_KEY_ID='', AWS_SECRET_ACCESS_KEY='', AWS_SESSION_TOKEN=''), scenario=scen()),
    # DSN proxy settings
    dict(name='proxy_dsn', dsn=HTTPS + '&proxyHost=$PROXYHOST$&proxyPort=$PROXYPORT$', https='trusted-dsn-proxy', scenario=scen()),
    dict(name='proxy_dsn_user', dsn=HTTPS + '&proxyHost=$PROXYHOST$&proxyPort=$PROXYPORT$&proxyUser=u%40x&proxyPassword=p%3Aw&proxyProtocol=http',
         https='trusted-dsn-proxy', scenario=scen()),
    dict(name='proxy_dsn_noproxy', dsn=HTTPS + '&proxyHost=$PROXYHOST$&proxyPort=$PROXYPORT$&noProxy=.snowflakecomputing.com&loginTimeout=1',
         https='trusted-dsn-proxy', scenario=scen()),
    dict(name='proxy_dsn_refused', dsn=HTTPS + '&proxyHost=127.0.0.1&proxyPort=1&loginTimeout=1', scenario=scen()),
    dict(name='proxy_dsn_ipv6', dsn=HTTPS + '&proxyHost=%5B%3A%3A1%5D&proxyPort=1&loginTimeout=1', scenario=scen()),
    # response body read errors
    dict(name='body_login_truncated', dsn=HTTP, scenario=scen(logins=[dict(LOGIN_OK, truncate=10)])),
    dict(name='body_login_cut', dsn=HTTP, scenario=scen(logins=[dict(LOGIN_OK, cut=40)])),
    dict(name='body_login_cut_gzip', dsn=HTTP, scenario=scen(logins=[dict(LOGIN_OK, cut=30, gzip=True)])),
    dict(name='body_login_cut_0', dsn=HTTP, scenario=scen(logins=[dict(LOGIN_OK, cut=0)])),
    dict(name='body_login_403_cut', dsn=HTTP, scenario=scen(logins=[{'status': 403, 'body_text': 'forbidden', 'cut': 2}])),
    dict(name='body_query_cut_once', dsn=HTTP, scenario=scen(queries=[dict(q, responses=[dict(q['responses'][0], cut=50)] + q['responses']) if q['sql'] == 'SELECT 1' else q for q in BASE['queries']])),
    dict(name='body_query_cut_twice', dsn=HTTP, scenario=scen(queries=[dict(q, responses=[dict(q['responses'][0], cut=50)] * 3) if q['sql'] == 'SELECT 1' else q for q in BASE['queries']])),
    dict(name='body_query_404_cut', dsn=HTTP, scenario=scen(queries=[dict(q, responses=[{'status': 404, 'body_text': 'nope', 'cut': 1}]) if q['sql'] == 'SELECT 1' else q for q in BASE['queries']])),
    dict(name='body_close_cut', dsn=HTTP, scenario=scen(posts={'/session': [{'body': {'success': True}, 'cut': 4}]})),
    dict(name='body_close_404_cut', dsn=HTTP, scenario=scen(posts={'/session': [{'status': 404, 'body_text': 'gone', 'cut': 1}]})),
    dict(name='body_okta_authn_cut', dsn=OKTA, https='trusted', scenario=okta_scen(authn={'body': {'sessionToken': 'ST-1'}, 'cut': 5})),
    dict(name='body_okta_sso_cut', dsn=OKTA, https='trusted', scenario=okta_scen(sso={'body_text': '<form action="x">', 'cut': 5})),
    # result chunks that fail, result columns other than TEXT (JSON results)
    dict(name='chunk0_403', dsn=CH_DSN, scenario=ch(data_0=[{'status': 403, 'body_text': 'denied'}])),
    dict(name='chunk0_403_twice_then_ok', dsn=CH_DSN, scenario=ch(data_0=[{'status': 403, 'body_text': 'x'}] * 2 + CH['gets']['/chunks/json/data_0'])),
    dict(name='chunk0_refused', dsn=CH_DSN, scenario=ch(data_0=[{'status': 0}])),
    dict(name='chunk0_bad_json', dsn=CH_DSN, scenario=ch(data_0=[{'body_text': '["A","B",null],[x'}])),
    dict(name='chunk0_number_cell', dsn=CH_DSN, scenario=ch(data_0=[{'body_text': '["A",1,null]'}])),
    dict(name='chunk0_empty', dsn=CH_DSN, scenario=ch(data_0=[{'body_text': ''}])),
    dict(name='chunk0_bad_gzip', dsn=CH_DSN, scenario=ch(data_0=[{'body_b64': base64.b64encode(b'\x1f\x8bxyz').decode()}])),
    dict(name='chunk0_short_gzip', dsn=CH_DSN, scenario=ch(data_0=[{'body_b64': base64.b64encode(b'\x1f\x8b\x08\x00').decode()}])),
    dict(name='chunk0_gzip_method', dsn=CH_DSN, scenario=ch(data_0=[{'body_b64': base64.b64encode(b'\x1f\x8b\x07\x00\x00\x00\x00\x00\x00\xff').decode()}])),
    dict(name='chunk0_cut', dsn=CH_DSN, scenario=ch(data_0=[{'body_text': '["A","B",null],["C","D",null]', 'cut': 9}])),
    dict(name='chunk1_403', dsn=CH_DSN, scenario=ch(data_1=[{'status': 403, 'body_text': 'denied'}])),
    dict(name='version_date', dsn=CH_DSN, scenario=version_as('date', '19000')),
    dict(name='version_date_neg', dsn=CH_DSN, scenario=version_as('date', '-1000')),
    dict(name='version_date_bad', dsn=CH_DSN, scenario=version_as('date', '19000.5')),
    dict(name='version_ts_ntz', dsn=CH_DSN, scenario=version_as('timestamp_ntz', '1700000000.123456789')),
    dict(name='version_ts_ntz_short', dsn=CH_DSN, scenario=version_as('timestamp_ntz', '-1.5')),
    dict(name='version_ts_ltz', dsn=CH_DSN, scenario=version_as('timestamp_ltz', '1700000000.100')),
    dict(name='version_ts_tz', dsn=CH_DSN, scenario=version_as('timestamp_tz', '1700000000.000000001 1980')),
    dict(name='version_ts_tz_utc', dsn=CH_DSN, scenario=version_as('timestamp_tz', '1700000000 1440')),
    dict(name='version_ts_tz_bad', dsn=CH_DSN, scenario=version_as('timestamp_tz', '1700000000')),
    dict(name='version_ts_tz_bad_off', dsn=CH_DSN, scenario=version_as('timestamp_tz', '1 x')),
    dict(name='version_time', dsn=CH_DSN, scenario=version_as('time', '45296.789')),
    dict(name='version_binary', dsn=CH_DSN, scenario=version_as('binary', '68693c')),
    dict(name='version_binary_bad', dsn=CH_DSN, scenario=version_as('binary', '6g')),
    dict(name='version_binary_odd', dsn=CH_DSN, scenario=version_as('binary', '686')),
    dict(name='version_boolean', dsn=CH_DSN, scenario=version_as('boolean', 'true')),
    dict(name='version_fixed', dsn=CH_DSN, scenario=version_as('fixed', '42.10', scale=2, precision=38)),
    dict(name='version_variant', dsn=CH_DSN, scenario=version_as('variant', '{"a": 1}')),
    dict(name='version_object', dsn=CH_DSN, scenario=version_as('object', '{"a": 1}', fields=[{'name': 'a', 'type': 'fixed'}])),
    dict(name='version_decfloat', dsn=CH_DSN, scenario=version_as('decfloat', '1.5e3')),
    dict(name='version_null_date', dsn=CH_DSN, scenario=version_as('date', None)),
    dict(name='tables_typed', dsn=CH_DSN, scenario=tables_as(['text', 'variant', 'date'])),
    dict(name='tables_typed_bad', dsn=CH_DSN, scenario=tables_as(['text', 'text', 'timestamp_ntz'])),
] + [dict(name='arrow_' + k, dsn=CH_DSN, scenario=version_arrow(k)) for k in sorted(ARROW_TYPES)] + [
    # OCSP (ocspFailOpen / SF_DISABLE_OCSP_CHECKS): responder, cache server, cache file
    ocsp_case('ocsp_open_good', 'open'),
    ocsp_case('ocsp_closed_good', 'closed'),
    ocsp_case('ocsp_env_good', 'env', env={'SF_DISABLE_OCSP_CHECKS': 'false'}),
    ocsp_case('ocsp_open_revoked', 'open', leaf='revoked'),
    ocsp_case('ocsp_closed_revoked', 'closed', leaf='revoked'),
    ocsp_case('ocsp_closed_inter_revoked', 'closed', inter='revoked'),
    ocsp_case('ocsp_open_unknown', 'open', leaf='unknown'),
    ocsp_case('ocsp_closed_unknown', 'closed', leaf='unknown', log_set=True),
    ocsp_case('ocsp_open_404', 'open', leaf='http404'),
    ocsp_case('ocsp_closed_404', 'closed', leaf='http404', log_set=True),
    ocsp_case('ocsp_open_500', 'open', inter='http500', log_set=True),
    ocsp_case('ocsp_open_unauthorized', 'open', leaf='unauthorized', log_set=True),
    ocsp_case('ocsp_open_badsig', 'open', leaf='badsig', log_set=True),
    ocsp_case('ocsp_open_wrongserial', 'open', leaf='wrongserial', log_set=True),
    ocsp_case('ocsp_open_stale', 'open', leaf='stale'),
    ocsp_case('ocsp_closed_stale', 'closed', leaf='stale', log_set=True),
    ocsp_case('ocsp_closed_nonext', 'closed', leaf='nonext', log_set=True),
    ocsp_case('ocsp_closed_future', 'closed', inter='future', log_set=True),
    ocsp_case('ocsp_open_none', 'open', leaf='none'),
    ocsp_case('ocsp_closed_none', 'closed', leaf='none', log_set=True),
    ocsp_case('ocsp_closed_test_no_url', 'closed', env={'SF_OCSP_TEST_NO_OCSP_RESPONDER_URL': 'TRUE'}, log_set=True),
    ocsp_case('ocsp_open_test_url', 'open', leaf='none', env={'SF_OCSP_TEST_RESPONDER_URL': 'http://$OCSP$/ocsp/leaf'}),
    ocsp_case('ocsp_cache_good', 'open', cache='good'),
    ocsp_case('ocsp_cache_revoked', 'open', cache='revoked'),
    ocsp_case('ocsp_cache_old', 'open', cache='old'),
    ocsp_case('ocsp_cache_short', 'open', cache='short'),
    ocsp_case('ocsp_cache_empty', 'closed', cache='empty'),
    ocsp_case('ocsp_cache_500', 'open', cache='http500', log_set=True),
    ocsp_case('ocsp_cache_garbage', 'open', cache='garbage'),
    ocsp_case('ocsp_cache_server_off', 'open', cache='good', env={'SF_OCSP_RESPONSE_CACHE_SERVER_ENABLED': 'false'}),
    ocsp_case('ocsp_seed_bad', 'open', seed=lambda keys: '{"x": [1, "y"]} not json'),
    ocsp_case('ocsp_seed_junk_entries', 'open', seed=lambda keys: json.dumps({keys['leaf']: [1, 'AAAA'], keys['inter']: ['x', 'y'], 'bad!': [1, 'x']})),
    ocsp_case('ocsp_seed_expired', 'open', seed=lambda keys: json.dumps({keys['leaf']: [1, 'MAA='], keys['inter']: [time.time(), '!!']})),
    # CRL (certRevocationCheckMode): distribution points, caches, modes
    crl_case('crl_enabled_good', 'ENABLED', crlleaf='good', crlinter='good'),
    crl_case('crl_advisory_good', 'ADVISORY', crlleaf='good', crlinter='good'),
    crl_case('crl_enabled_revoked_leaf', 'ENABLED', crlleaf='revoked', crlinter='good'),
    crl_case('crl_advisory_revoked_inter', 'ADVISORY', crlleaf='good', crlinter='revoked'),
    crl_case('crl_enabled_404', 'ENABLED', crlleaf='http404', crlinter='good', log_set=True),
    crl_case('crl_advisory_404', 'ADVISORY', crlleaf='http404', crlinter='good'),
    crl_case('crl_enabled_expired', 'ENABLED', crlleaf='good', crlinter='expired', log_set=True),
    crl_case('crl_enabled_garbage', 'ENABLED', crlleaf='garbage', crlinter='good', log_set=True),
    crl_case('crl_enabled_badsig', 'ENABLED', crlleaf='badsig', crlinter='good', log_set=True),
    crl_case('crl_enabled_idp', 'ENABLED', crlleaf='idp', crlinter='good'),
    crl_case('crl_enabled_idpother', 'ENABLED', crlleaf='idpother', crlinter='good', log_set=True),
    crl_case('crl_enabled_no_dp', 'ENABLED', crlleaf='good', log_set=True),
    crl_case('crl_enabled_no_dp_allowed', 'ENABLED', '&crlAllowCertificatesWithoutCrlURL=true', crlleaf='good'),
    crl_case('crl_advisory_no_dp', 'ADVISORY'),
    crl_case('crl_enabled_short', 'ENABLED', crlleaf='good', crlinter='good', short=True),
    crl_case('crl_disk_disabled', 'ENABLED', '&crlOnDiskCacheDisabled=true', crlleaf='good', crlinter='good'),
    crl_case('crl_memory_disabled', 'ENABLED', '&crlInMemoryCacheDisabled=true', crlleaf='good', crlinter='good'),
    crl_case('crl_max_size', 'ENABLED', '&crlDownloadMaxSize=100', crlleaf='good', crlinter='good', log_set=True),
    crl_case('crl_with_ocsp', 'ENABLED', '&ocspFailOpen=true', crlleaf='good', crlinter='good'),
    # Arrow result chunks that end early (arrow-go's ipc.Reader texts) or fail to convert
    dict(name='arrow_chunk_cut_schema', dsn=CH_DSN, scenario=cha(cut=2)),
    dict(name='arrow_chunk_cut_schema_meta', dsn=CH_DSN, scenario=cha(cut=100)),
    dict(name='arrow_chunk_cut_boundary', dsn=CH_DSN, scenario=cha(cut=792)),
    dict(name='arrow_chunk_cut_meta', dsn=CH_DSN, scenario=cha(cut=800)),
    dict(name='arrow_chunk_cut_body', dsn=CH_DSN, scenario=cha(cut=1100)),
    dict(name='arrow_chunk_end_boundary', dsn=CH_DSN, scenario=cha(keep=1232)),
    dict(name='arrow_chunk_end_body', dsn=CH_DSN, scenario=cha(keep=1100)),
    dict(name='arrow_chunk_end_cont', dsn=CH_DSN, scenario=cha(keep=794)),
    dict(name='arrow_chunk_end_len', dsn=CH_DSN, scenario=cha(keep=796), go_timeout=60),
    dict(name='arrow_chunk_end_schema', dsn=CH_DSN, scenario=cha(keep=500)),
    dict(name='arrow_inline_bad_type', dsn=CH_DSN, scenario=cha(comment_type='null')),
    dict(name='arrow_chunk_bad_type', dsn=CH_DSN, scenario=cha(comment_type='null', inline=False, prefetch=1)),
    dict(name='arrow_chunk_bad_type_concurrent', dsn=CH_DSN, scenario=cha(comment_type='null', inline=False)),
    dict(name='arrow_chunk_ok_prefetch1', dsn=CH_DSN, scenario=cha(prefetch=1)),
] + [
    # numbers Go's json reports with their literal, malformed JSON
    dict(name='num_session_frac', dsn=HTTP, scenario=scen(logins=[{'body_text': json.dumps(LOGIN_OK['body']).replace('"$SID$"', '1.5')}])),
    dict(name='num_validity_frac', dsn=HTTP, scenario=scen(logins=[{'body_text': json.dumps(login_with(validityInSeconds='VV')['body']).replace('"VV"', '3600.50').replace('"$SID$"', '1')}])),
    dict(name='num_session_exp', dsn=HTTP, scenario=scen(logins=[{'body_text': json.dumps(LOGIN_OK['body']).replace('"$SID$"', '1E3')}])),
    dict(name='num_session_huge', dsn=HTTP, scenario=scen(logins=[{'body_text': json.dumps(LOGIN_OK['body']).replace('"$SID$"', '1e400')}])),
    dict(name='num_session_u64', dsn=HTTP, scenario=scen(logins=[{'body_text': json.dumps(LOGIN_OK['body']).replace('"$SID$"', '18446744073709551615')}])),
    dict(name='num_dup_keys', dsn=HTTP, scenario=scen(logins=[{'body_text': json.dumps(LOGIN_OK['body']).replace('"$SID$"', '2.5, "sessionId": 7')}])),
    dict(name='json_syntax_login', dsn=HTTP, scenario=scen(logins=[{'body_text': '{"data": x}'}])),
    dict(name='json_syntax_login_trailing', dsn=HTTP, scenario=scen(logins=[{'body_text': '{"success": false, "code": "390100", "message": "m"} xx'}])),
    dict(name='json_syntax_query', dsn=HTTP, scenario=scen(queries=[dict(q, responses=[{'body_text': '{"data": {"rowtype": [}'}]) if q['sql'] == 'SELECT 1' else q for q in BASE['queries']])),
    dict(name='json_invalid_utf8', dsn=HTTP, scenario=scen(logins=[{'body_b64': base64.b64encode(json.dumps(LOGIN_OK['body']).replace('9.38.2', 'X').replace('"$SID$"', '1').encode().replace(b'X', b'\xff')).decode()}])),
    dict(name='body_login_400_truncated', dsn=HTTP, scenario=scen(logins=[{'status': 400, 'body_text': 'bad', 'truncate': 3}])),
    dict(name='body_query_truncated_once', dsn=HTTP, scenario=scen(queries=[dict(q, responses=[dict(q['responses'][0], truncate=7)] + q['responses']) if q['sql'] == 'SELECT 1' else q for q in BASE['queries']])),
    dict(name='body_query_truncated_twice', dsn=HTTP, scenario=scen(queries=[dict(q, responses=[dict(q['responses'][0], truncate=7)] * 3) if q['sql'] == 'SELECT 1' else q for q in BASE['queries']])),
    dict(name='body_close_truncated', dsn=HTTP, scenario=scen(posts={'/session': [{'body': {'success': True}, 'truncate': 4}]})),
]

UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
SUBS = [
    (re.compile(r'clientStartTime=\d+'), 'clientStartTime=<ms>'),
    (re.compile(r'^time=\S+ ', re.M), 'time=T '),
    (re.compile(r'Connection failed after \S+ milliseconds'), 'Connection failed after D milliseconds'),
    # OCSP times (validity, revocation) of responses made at run time
    (re.compile(r'20\d\d-\d\d-\d\d \d\d:\d\d:\d\d \+0000 UTC'), '<time>'),
    # the OCSP cache server's retry count depends on Go's random back-off within 5 s
    (re.compile(r'(OCSP Cache Server\. timeout after 5s and) [23] attempts'), r'\1 N attempts'),
]


def norm(s, port):
    s = UUID.sub('<uuid>', s).replace(str(port), '$PORT$')
    for r, t in SUBS:
        s = r.sub(t, s)
    return s


def sigv4_check(env_):
    """Verify an attestation's SigV4 signature (GetCallerIdentity envelope)."""
    h = env_['headers']
    auth = h['Authorization']
    m = re.match(r'AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/sts/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]+)$', auth)
    assert m, auth
    akid, date, region, signed, sig = m.groups()
    from urllib.parse import urlsplit
    u = urlsplit(env_['url'])
    host, path, query = u.netloc, u.path, u.query
    if u.scheme == 'https' and host.endswith(':443'):
        host = host[:-4]
    canon_uri = path or '/'
    lines = []
    for n in signed.split(';'):
        v = host if n == 'host' else {k.lower(): v for k, v in h.items()}[n]
        lines.append('%s:%s\n' % (n, v))
    creq = '\n'.join(['POST', canon_uri, query, ''.join(lines), signed, hashlib.sha256(b'').hexdigest()])
    sts = 'AWS4-HMAC-SHA256\n%s\n%s/%s/sts/aws4_request\n%s' % (h['X-Amz-Date'], date, region, hashlib.sha256(creq.encode()).hexdigest())
    secret = AWS_ENV['AWS_SECRET_ACCESS_KEY']
    k = hmac.new(('AWS4' + secret).encode(), date.encode(), hashlib.sha256).digest()
    for p in (region, 'sts', 'aws4_request'):
        k = hmac.new(k, p.encode(), hashlib.sha256).digest()
    want = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return want == sig


def norm_body(b):
    m = re.search(r'"TOKEN":"([A-Za-z0-9+/=]+)","PROVIDER":"AWS"', b)
    if not m:
        return b
    e = json.loads(base64.b64decode(m.group(1)))
    ok = sigv4_check(e)
    e['headers']['X-Amz-Date'] = '<date>'
    e['headers']['Authorization'] = re.sub(r'/\d{8}/', '/<d>/', re.sub(r'Signature=[0-9a-f]+', 'Signature=<%s>' % ('valid' if ok else 'INVALID'), e['headers']['Authorization']))
    return b.replace(m.group(1), 'AWS:' + json.dumps(e, sort_keys=True))


TELE = {'go': 0, 'rust': 0}


def reqs_of(logf, port, side):
    """Requests in order, result-chunk GETs (downloaded concurrently by Go) sorted after
    the others."""
    main, chunks = [], []
    for r in reqs_raw(logf, port, side):
        (chunks if r.startswith('GET /chunks/') else main).append(r)
    return main + sorted(chunks)


def reqs_raw(logf, port, side):
    """The requests, without gosnowflake's /telemetry/send uploads (ADR-019: counted; the
    port must send none)."""
    out = []
    if os.path.exists(logf):
        for l in open(logf):
            r = json.loads(l)
            if r['target'].split('?')[0] == '/telemetry/send':
                TELE[side] += 1
                continue
            hs = ['%s: %s' % (k, '<n>' if k.lower() == 'content-length' else v) for k, v in r['headers']]
            body = adr019.go_body(r['body']) if side == 'go' else r['body']
            out.append(norm('%s %s\n%s\n\n%s' % (r['method'], r['target'], '\n'.join(hs), norm_body(body)), port))
    return out


def wait_file(p):
    for _ in range(500):
        if os.path.exists(p) and open(p).read().strip():
            return
        time.sleep(0.01)
    raise RuntimeError('no ' + p)


def cache_state(home, port):
    out = {}
    for root, dirs, files in os.walk(home):
        for f in files:
            p = os.path.join(root, f)
            rel = os.path.relpath(p, home)
            if rel.startswith(('tmp', 'ocspcache')):
                continue
            out[rel] = (oct(os.stat(p).st_mode & 0o777), norm(open(p, 'rb').read().decode('utf-8', 'replace'), port))
    return out


def ocsp_state(d, home, case):
    """The OCSP responder/cache server requests (a list, or a set for cases whose retry count
    is random) and the OCSP cache file with keys named by certificate, times and responses
    masked."""
    if case.get('https') != 'ocsp':
        return None
    lp = os.path.join(d, 'ocsplog')
    log = open(lp).read().splitlines() if os.path.exists(lp) else []
    if case['ocsp'].get('log_set'):
        log = sorted(set(log))
    names = {v: k for k, v in json.load(open(os.path.join(d, 'keys.json'))).items()}
    cdir = os.path.join(home, 'ocspcache')
    oaddr = open(os.path.join(d, 'ocspaddr')).read()
    files = {}
    if os.path.isdir(cdir):
        for f in sorted(os.listdir(cdir)):
            p = os.path.join(cdir, f)
            if os.path.isdir(p):
                files[f] = 'dir %s' % oct(os.stat(p).st_mode & 0o777)
                for g in sorted(os.listdir(p)):
                    q = os.path.join(p, g)
                    raw = open(q, 'rb').read()
                    files[f + '/' + g.replace(oaddr.replace(':', '%3A'), '$OCSP$')] = (
                        oct(os.stat(q).st_mode & 0o777), raw[:1] == b'0')
                continue
            raw = open(p, 'rb').read()
            try:
                m = json.loads(raw) if raw.strip() else None
                shown = {names.get(k, k): [type(v[0]).__name__, 'resp' if isinstance(v[1], str) else v[1]] for k, v in m.items()} if isinstance(m, dict) else m
                # the file's bytes must also be what json.Marshal writes (sorted keys, no spaces)
                shape = re.sub(rb'\[[0-9.e+-]+,"[A-Za-z0-9+/=]+"\]', b'E', raw)
                for k in names:
                    shape = shape.replace(k.encode(), b'K')
            except ValueError:
                shown, shape = 'not json', b''
            files[f] = (oct(os.stat(p).st_mode & 0o777), shown, shape.decode('utf-8', 'replace'))
    return {'log': log, 'files': files}


def run_side(case, side, port):
    d = tempfile.mkdtemp(prefix='sfa-', dir=SCRATCH)
    home = os.path.join(d, 'home')
    os.makedirs(home)
    procs = []
    try:
        sf = os.path.join(d, 'scenario.json')
        pf, lf = os.path.join(d, 'port'), os.path.join(d, 'log')
        text = json.dumps(case['scenario']).replace('$PORTNUM$', str(port))
        open(sf, 'w').write(text)
        procs.append(subprocess.Popen([MOCK, sf, pf, lf, str(port)]))
        wait_file(pf)
        env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'SF_', 'XDG_', 'HTTP', 'IDENTITY_', 'SNOWFLAKE_', 'NO_PROXY', 'no_proxy', 'http', 'https', 'SSL_CERT'))}
        env['HOME'] = home
        env['TMPDIR'] = os.path.join(home, 'tmp')
        os.makedirs(env['TMPDIR'])
        env['AWS_EC2_METADATA_DISABLED'] = 'true'
        env['AWS_CONFIG_FILE'] = '/nonexistent/c'
        env['AWS_SHARED_CREDENTIALS_FILE'] = '/nonexistent/s'
        for m in case.get('mkdirs', []):
            os.makedirs(os.path.join(home, m), mode=0o700)
        if 'cache' in case:
            cd = os.path.join(home, '.cache', 'snowflake')
            os.makedirs(cd)
            os.chmod(cd, case.get('cache_mode', 0o700))
            files = case['cache'](port) if callable(case['cache']) else case['cache']
            for n, c in files.items():
                p = os.path.join(cd, n)
                open(p, 'w').write(c.replace('$PORT$', str(port)))
                os.chmod(p, 0o600)
        for k, v in case.get('env', {}).items():
            env[k] = v.replace('$PORT$', str(port)).replace('$HOME$', home)
        dsn = case['dsn'].replace('$PORT$', str(port)).replace('$BASE$', 'http://127.0.0.1:%d' % port)
        https = case.get('https')
        if https == 'ocsp':
            # a chain whose leaf and intermediate name a local OCSP responder (ocspfront)
            af, ca = os.path.join(d, 'addr'), os.path.join(d, 'ca.pem')
            o = case['ocsp']
            procs.append(subprocess.Popen([OCSPFRONT, '-upstream', '127.0.0.1:%d' % port, '-ca', ca, '-addr', af,
                                           '-log', os.path.join(d, 'connects'), '-ocsplog', os.path.join(d, 'ocsplog'),
                                           '-keys', os.path.join(d, 'keys.json'), '-leaf', o.get('leaf', 'good'),
                                           '-inter', o.get('inter', 'good'), '-cache', o.get('cache', 'none'),
                                           '-crlleaf', o.get('crlleaf', 'none'), '-crlinter', o.get('crlinter', 'none')]
                                          + (['-short'] if o.get('short') else [])))
            wait_file(af)
            a = dict(x.split('=', 1) for x in open(af).read().split())
            env['HTTPS_PROXY'] = 'http://' + a['proxy']
            env['SSL_CERT_FILE'] = ca
            env['SF_OCSP_RESPONSE_CACHE_SERVER_URL'] = 'http://%s/cache' % a['ocsp']
            env['SF_OCSP_RESPONSE_CACHE_DIR'] = os.path.join(home, 'ocspcache')
            env['SNOWFLAKE_CRL_ON_DISK_CACHE_DIR'] = os.path.join(home, 'ocspcache', 'crls')
            open(os.path.join(d, 'ocspaddr'), 'w').write(a['ocsp'])
            for k, v in o.get('env', {}).items():
                env[k] = v.replace('$OCSP$', a['ocsp']).replace('$HOME$', home)
            if 'seed' in o:
                # a cache file from a previous run (entries named by certificate)
                keys = json.load(open(os.path.join(d, 'keys.json')))
                os.makedirs(env['SF_OCSP_RESPONSE_CACHE_DIR'], exist_ok=True)
                open(os.path.join(env['SF_OCSP_RESPONSE_CACHE_DIR'], 'ocsp_response_cache.json'), 'w').write(
                    o['seed'](keys))
        elif https:
            af, ca = os.path.join(d, 'addr'), os.path.join(d, 'ca.pem')
            procs.append(subprocess.Popen([TLSFRONT, '-upstream', '127.0.0.1:%d' % port, '-ca', ca, '-addr', af,
                                           '-log', os.path.join(d, 'connects'),
                                           '-names', '*.snowflakecomputing.com,*.okta.com,*.example.com,*.amazonaws.com']))
            wait_file(af)
            a = dict(x.split('=', 1) for x in open(af).read().split())
            if https == 'trusted-dsn-proxy':
                h, p = a['proxy'].rsplit(':', 1)
                dsn = dsn.replace('$PROXYHOST$', h).replace('$PROXYPORT$', p)
            else:
                env['HTTPS_PROXY'] = 'http://' + a['proxy']
            if https.startswith('trusted'):
                env['SSL_CERT_FILE'] = ca
        if side == 'go':
            env['SNOWFLAKE_DISABLE_PLATFORM_DETECTION'] = 'true'
            try:
                p = subprocess.run([PROBE, 'analyze', dsn], capture_output=True, env=env, cwd=home,
                                   timeout=case.get('go_timeout', 600))
            except subprocess.TimeoutExpired:
                # gosnowflake waits forever (the port must decline)
                p = None
            if p is None:
                result = ('hang', 'no answer after %ds' % case.get('go_timeout', 600))
            elif not p.stdout and b'panic: ' in p.stderr:
                # gosnowflake panicked (e.g. a type assertion on an Arrow column): the port
                # must decline.
                result = ('panic', p.stderr.decode(errors='replace').split('\n', 1)[0])
            else:
                r = json.loads(p.stdout)[0]
                result = ('error', r['error']) if r.get('error') else ('json', r.get('json'))
        else:
            p = subprocess.run([RUST, dsn], capture_output=True, env=env, cwd=home, timeout=600)
            o = p.stdout.decode()
            if o.startswith('ERROR: '):
                result = ('error', o[len('ERROR: '):].rstrip('\n'))
            elif o.startswith('UNSUPPORTED: '):
                result = ('unsupported', o[len('UNSUPPORTED: '):].strip())
            else:
                result = ('json', o)
        time.sleep(0.1)
        for pr in procs:
            pr.kill()
            pr.wait()
        procs = []
        connects = sorted(set(open(os.path.join(d, 'connects')).read().split('\n'))) if os.path.exists(os.path.join(d, 'connects')) else []
        return {
            'result': (result[0], norm(result[1] or '', port)),
            'stderr': norm(''.join(l for l in p.stderr.decode().splitlines(True) if 'source=telemetry.go:' not in l), port) if p else '',
            'requests': reqs_of(lf, port, side),
            'cache': cache_state(home, port),
            'connects': [c for c in connects if c],
            'ocsp': ocsp_state(d, home, case),
        }
    finally:
        for pr in procs:
            pr.kill()
            pr.wait()
        shutil.rmtree(d, ignore_errors=True)


def main():
    args = sys.argv[1:]
    only = set()
    if '--only' in args:
        only = set(args[args.index('--only') + 1].split(','))
    if '--list' in args:
        for c in CASES:
            print(c['name'])
        return 0
    same, declined, diff = 0, 0, []
    for c in CASES:
        if only and c['name'] not in only:
            continue
        # one port for both sides (it is part of cache keys and URLs)
        so = socket.socket()
        so.bind(('127.0.0.1', 0))
        port = so.getsockname()[1]
        so.close()
        g = run_side(c, 'go', port)
        r = run_side(c, 'rust', port)
        if r['result'][0] == 'unsupported':
            declined += 1
            print('%-32s DECLINED %s   (go: %s)' % (c['name'], r['result'][1][:100], g['result'][1][:100].replace('\n', ' ')))
            continue
        ds = [k for k in ('result', 'stderr', 'requests', 'cache', 'connects', 'ocsp') if g[k] != r[k]]
        if ds:
            diff.append(c['name'])
            print('%-32s DIFFERENT %s' % (c['name'], ds))
            for k in ds:
                print('  --- %s\n  go:   %r\n  rust: %r' % (k, g[k], r[k]))
        else:
            same += 1
            print('%-32s identical  %s' % (c['name'], g['result'][1][:110].replace('\n', ' ') if g['result'][0] == 'error' else '(schema)'))
    print('\n%d cases: %d identical, %d declined, %d different %s' % (same + declined + len(diff), same, declined, len(diff), diff))
    print('ADR-019: /telemetry/send left out: go=%(go)d rust=%(rust)d' % TELE)
    return 1 if diff or TELE['rust'] else 0


if __name__ == '__main__':
    sys.exit(main())
