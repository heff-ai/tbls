#!/usr/bin/env python3
"""Writes logcases/*.json: scenarios for logcmp.py whose credentials take the auth library's
other logged paths (2LO service account, impersonated_service_account files, external_account
with a URL subject token, STS and impersonation, GCE metadata), on top of basic.json's API
routes."""
import json, os
HERE = os.path.dirname(os.path.abspath(__file__))
base = json.load(open(os.path.join(HERE, '../fixtures/cases/basic.json')))
key = open(os.path.join(HERE, '../../../drivers-spanner-rs/tests/fixtures/testkey.pem')).read()
API = base['scenario']['routes']
DSN = 'bq://proj/ds?creds={{W}}/home/creds.json'
IMP = '/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken'
SA = {'type': 'service_account', 'project_id': 'proj', 'private_key_id': 'kid1', 'private_key': key,
      'client_email': 'svc@proj.iam.gserviceaccount.com', 'client_id': '1',
      'token_uri': 'https://oauth2.googleapis.com/token'}
USER = {'type': 'authorized_user', 'client_id': 'cid', 'client_secret': 'csec', 'refresh_token': 'rtok'}
EXT = {'type': 'external_account',
       'audience': '//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x',
       'subject_token_type': 'urn:ietf:params:oauth:token-type:jwt',
       'token_url': 'https://sts.googleapis.com/v1/token',
       'credential_source': {'url': 'http://{{PLAIN}}/subject', 'headers': {'Metadata': 'True'}}}
STS_OK = {'method': 'POST', 'uri': '/v1/token', 'headers': {'Content-Type': 'application/json'},
          'body': '{"access_token":"sts-tok","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}'}
SUBJ = {'uri': '/subject', 'body': 'subject-token-value'}
IMP_OK = {'method': 'POST', 'uri': IMP, 'headers': {'Content-Type': 'application/json'},
          'body': '{"accessToken":"imp-tok","expireTime":"2099-01-01T00:00:00Z"}'}
MD_TOKEN = '/computeMetadata/v1/instance/service-accounts/default/token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fbigquery'
MD_UD = '/computeMetadata/v1/universe/universe-domain'


def case(name, creds=None, routes=(), token=None, env=None, files=None):
    c = {'name': name, 'args': ['out', DSN if creds else 'bq://proj/ds'], 'scenario': {'routes': list(routes) + API}}
    if creds:
        c['files'] = {'home/creds.json': json.dumps(creds)}
    if token:
        c['scenario']['token'] = token
    if env:
        c['env'] = env
    json.dump(c, open(os.path.join(HERE, 'logcases', name + '.json'), 'w'), indent=1)


case('log_sa_2lo', SA)
case('log_sa_2lo_400', SA, token={'status': 400, 'body': '{"error":"invalid_grant","error_description":"bad"}'})
case('log_sa_2lo_html', SA, token={'status': 502, 'body': '<html>bad gateway</html>'})
case('log_imp_file', {'type': 'impersonated_service_account', 'service_account_impersonation_url':
                      'https://iamcredentials.googleapis.com' + IMP, 'source_credentials': USER}, [IMP_OK])
case('log_imp_file_403', {'type': 'impersonated_service_account', 'service_account_impersonation_url':
                          'https://iamcredentials.googleapis.com' + IMP, 'source_credentials': USER},
     [dict(IMP_OK, status=403, body='{"error":{"code":403,"message":"denied"}}')])
case('log_ext_url', EXT, [SUBJ, STS_OK])
case('log_ext_url_json', dict(EXT, credential_source={'url': 'http://{{PLAIN}}/subject', 'format': {'type': 'json', 'subject_token_field_name': 'tok'}}),
     [{'uri': '/subject', 'body': '{"tok":"subj","x":[1,2.5e-9]}'}, STS_OK])
case('log_ext_imp', dict(EXT, service_account_impersonation_url='https://iamcredentials.googleapis.com' + IMP), [SUBJ, STS_OK, IMP_OK])
case('log_ext_sts_400', EXT, [SUBJ, dict(STS_OK, status=400, body='{"error":"invalid_request"}')])
case('log_ext_subject_500', EXT, [dict(SUBJ, status=500, body='oops')])
case('log_gce', routes=[{'uri': MD_TOKEN, 'headers': {'Metadata-Flavor': 'Google', 'Content-Type': 'application/json'},
                         'body': '{"access_token":"md-tok","expires_in":3599,"token_type":"Bearer"}'},
                        {'uri': MD_UD, 'headers': {'Metadata-Flavor': 'Google'}, 'body': 'googleapis.com'}],
     env={'GCE_METADATA_HOST': '{{PLAIN}}'})
case('log_gce_retry', routes=[{'uri': MD_TOKEN, 'status': 503, 'body': 'busy', 'times': 1},
                              {'uri': MD_TOKEN, 'headers': {'Content-Type': 'application/json'},
                               'body': '{"access_token":"md-tok","expires_in":3599,"token_type":"Bearer"}'},
                              {'uri': MD_UD, 'status': 404, 'body': 'nf'}],
     env={'GCE_METADATA_HOST': '{{PLAIN}}'})
