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
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
FX = os.path.join(CRATE, 'tests/fixtures')
SCRATCH = '/tmp/claude-0/s/471792556918/scratchpad'
PROBE = os.environ.get('PROBE', SCRATCH + '/probes/drivers-snowflake-rs/probe')
RUST = os.path.join(CRATE, 'target/debug/examples/analyze')
MOCK = os.path.join(CRATE, 'target/debug/examples/mock')
TLSFRONT = os.environ.get('TLSFRONT', SCRATCH + '/fdx/tlsfront/tlsfront')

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
    (re.compile(r'"APPLICATION_PATH":"[^"]*"'), '"APPLICATION_PATH":"<exe>"'),
    (re.compile(r'^time=\S+ ', re.M), 'time=T '),
    (re.compile(r'Connection failed after \S+ milliseconds'), 'Connection failed after D milliseconds'),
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
            out.append(norm('%s %s\n%s\n\n%s' % (r['method'], r['target'], '\n'.join(hs), norm_body(r['body'])), port))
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
            if rel.startswith('tmp'):
                continue
            out[rel] = (oct(os.stat(p).st_mode & 0o777), norm(open(p, 'rb').read().decode('utf-8', 'replace'), port))
    return out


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
        if https:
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
            p = subprocess.run([PROBE, 'analyze', dsn], capture_output=True, env=env, cwd=home, timeout=600)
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
            'stderr': norm(''.join(l for l in p.stderr.decode().splitlines(True) if 'source=telemetry.go:' not in l), port),
            'requests': reqs_of(lf, port, side),
            'cache': cache_state(home, port),
            'connects': [c for c in connects if c],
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
        ds = [k for k in ('result', 'stderr', 'requests', 'cache', 'connects') if g[k] != r[k]]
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
