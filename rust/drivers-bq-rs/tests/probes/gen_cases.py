#!/usr/bin/env python3
"""Synthetic fake-server scenarios: features, edge cases, error paths, retries."""
import json, os, sys

OUT = sys.argv[1]
CREDS = '{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}'
B = '/bigquery/v2/projects/'
Q = '?alt=json&prettyPrint=false'

def ds_uri(p='proj', d='ds'): return f'{B}{p}/datasets/{d}{Q}'
def list_uri(p='proj', d='ds', tok=''): return f'{B}{p}/datasets/{d}/tables?alt=json&pageToken={tok}&prettyPrint=false'
def tbl_uri(t, p='proj', d='ds'): return f'{B}{p}/datasets/{d}/tables/{t}{Q}'
def ref(t, p='proj', d='ds'): return {'tableReference': {'projectId': p, 'datasetId': d, 'tableId': t}, 'id': f'{p}:{d}.{t}', 'kind': 'bigquery#table', 'type': 'TABLE'}
def tbl(t, fields=None, p='proj', d='ds', **kw):
    x = {'kind': 'bigquery#table', 'id': f'{p}:{d}.{t}', 'tableReference': {'projectId': p, 'datasetId': d, 'tableId': t}, 'type': 'TABLE', 'schema': {'fields': fields or [{'name': 'id', 'type': 'INTEGER', 'mode': 'REQUIRED'}]}}
    x.update(kw); return x
def R(uri, body, status=200, **kw):
    r = {'uri': uri, 'status': status, 'body': body if isinstance(body, str) else json.dumps(body)}
    r.update(kw); return r
DS = {'kind': 'bigquery#dataset', 'id': 'proj:ds', 'datasetReference': {'projectId': 'proj', 'datasetId': 'ds'}}

cases = {}
def case(name, routes, args=None, env=None, files=None, timeout=90, **scen):
    f = {'home/creds.json': CREDS}
    f.update(files or {})
    s = {'routes': routes}; s.update(scen)
    cases[name] = {'name': name, 'scenario': s, 'files': f, 'args': args or ['out', 'bq://proj/ds?creds={{W}}/home/creds.json'], 'env': env or {}, 'timeout': timeout}

def simple(tables, ds=None, extra=None):
    rs = [R(ds_uri(), ds or DS), R(list_uri(), {'tables': [ref(t['tableReference']['tableId']) for t in tables]})]
    rs += [R(tbl_uri(t['tableReference']['tableId']), t) for t in tables]
    return rs + (extra or [])

# --- features ---
case('labels', simple([tbl('t', labels={'z': '1', 'a': '', 'k:x': 'v:w', 'ü': 'ñ', 'b': 'x y'})], ds=dict(DS, labels={'env': 'prod', 'team': 'data', 'a': '', 'x:y': 'z'}, description='Line1\nLine2 | pipe <b>html</b> & "q"')))
case('nested', simple([tbl('t', [
    {'name': 'a', 'type': 'STRING', 'mode': 'REQUIRED', 'description': 'A\ncol'},
    {'name': 'r', 'type': 'RECORD', 'mode': 'REPEATED', 'description': 'rec', 'fields': [
        {'name': 'x', 'type': 'INTEGER'},
        {'name': 'y', 'type': 'RECORD', 'fields': [{'name': 'z', 'type': 'TIMESTAMP', 'mode': 'REQUIRED'}, {'name': 'w', 'type': 'GEOGRAPHY', 'mode': 'NULLABLE'}]},
        {'name': 'e', 'type': 'RECORD', 'fields': []}]},
    {'name': 'n', 'type': 'NUMERIC', 'precision': '10', 'scale': '2', 'maxLength': '5', 'policyTags': {'names': ['p']}, 'defaultValueExpression': 'CURRENT_TIMESTAMP()', 'collation': 'und:ci'},
    {'name': 'j', 'type': 'JSON'}, {'name': 'rg', 'type': 'RANGE', 'rangeElementType': {'type': 'DATE'}},
    {'name': '', 'type': ''}, {'name': 'u', 'type': 'BIGNUMERIC', 'mode': 'weird'}], description='table desc')]))
case('types', simple([tbl('v1', type='VIEW', view={'query': 'SELECT * FROM `proj.ds.base` JOIN other.ext e ON true', 'useLegacySql': False}),
    tbl('base'), tbl('mv', type='MATERIALIZED_VIEW', materializedView={'query': 'SELECT 1', 'enableRefresh': True, 'refreshIntervalMs': '1800000', 'maxStaleness': '0-0 0 0:30:0'}),
    tbl('ext', type='EXTERNAL', externalDataConfiguration={'sourceUris': ['gs://b/x.csv'], 'sourceFormat': 'CSV', 'csvOptions': {'quote': '', 'skipLeadingRows': '1'}, 'schema': {'fields': [{'name': 'c', 'type': 'STRING'}]}}),
    tbl('snap', type='SNAPSHOT', snapshotDefinition={'baseTableReference': {'projectId': 'proj', 'datasetId': 'ds', 'tableId': 'base'}, 'snapshotTime': '2024-01-01T00:00:00Z'}),
    tbl('clone', cloneDefinition={'baseTableReference': {'projectId': 'proj', 'datasetId': 'ds', 'tableId': 'base'}, 'cloneTime': 'bad'}),
    tbl('v2', type='VIEW', view={'query': 'WITH x AS (SELECT * FROM base) SELECT * FROM x, `proj`.ds.mv, [proj:ds.snap]', 'useLegacySql': True}),
    tbl('bt', type='EXTERNAL', externalDataConfiguration={'sourceFormat': 'BIGTABLE', 'bigtableOptions': {'columnFamilies': [{'familyId': 'f', 'columns': [{'qualifierEncoded': 'YWJj'}, {'qualifierString': 'q'}, {'qualifierEncoded': 'YW\nJj'}]}]}}),
    tbl('pk', tableConstraints={'primaryKey': {'columns': ['id']}, 'foreignKeys': [{'name': 'fk', 'referencedTable': {'projectId': 'proj', 'datasetId': 'ds', 'tableId': 'base'}, 'columnReferences': [{'referencingColumn': 'id', 'referencedColumn': 'id'}]}]},
        timePartitioning={'type': 'DAY', 'expirationMs': '86400000', 'field': 'ts'}, rangePartitioning={'field': 'id', 'range': {'start': '0', 'end': '100', 'interval': '10'}}, clustering={'fields': ['id']},
        streamingBuffer={'estimatedBytes': '1', 'estimatedRows': '2', 'oldestEntryTime': '3'}, encryptionConfiguration={'kmsKeyName': 'k'}, resourceTags={'a/b': 'c'}, requirePartitionFilter=True),
    tbl('dp', type='VIEW', view={'query': 'SELECT 1', 'privacyPolicy': {'differentialPrivacyPolicy': {'deltaBudget': 0.5, 'epsilonBudget': 'Infinity', 'maxEpsilonPerQuery': 'NaN', 'privacyUnitColumn': 'id', 'maxGroupsContributed': '1'}}}),
    ]))
case('fullid', simple([tbl('t1', id='other:elsewhere.t1'), tbl('t2', id='proj:ds.ds.t2'), tbl('t3', id=''), tbl('t4', id='proj:ds.')]))
case('crossref', [R(ds_uri(), DS), R(list_uri(), {'tables': [ref('a', p='p2', d='d2'), ref('b')]}), R(tbl_uri('a', 'p2', 'd2'), tbl('a', p='p2', d='d2')), R(tbl_uri('b'), tbl('b'))])
pages = [R(ds_uri(), DS), R(list_uri(), {'tables': [ref('t1'), ref('t2')], 'nextPageToken': 'a+b/c='}), R(list_uri(tok='a%2Bb%2Fc%3D'), {'tables': [], 'nextPageToken': 'p3'}),
         R(list_uri(tok='p3'), {'tables': [ref('t3')], 'nextPageToken': ''})] + [R(tbl_uri(t), tbl(t)) for t in ('t1', 't2', 't3')]
case('paging', pages)
case('empty_dataset', [R(ds_uri(), {}), R(list_uri(), {})])
case('status204', [R(ds_uri(), '', status=204), R(list_uri(), '', status=204)])
case('echo_ids', [R(ds_uri(), DS), R(list_uri(), {'tables': [ref(t) for t in ['t 1', 'té', 'a?b', 'a#b', 'a/b', 'a%b', 'a[b]', "a!$&'()*+,;=:@b", 'a{b}', 'a"b', 'a\\b', 'tab\tx', '%41']]})], echoTables=True)
case('dataset_escape', [R(list_uri(d='d%20s'), {'tables': []})], args=['out', 'bq://proj/d%20s?creds={{W}}/home/creds.json'], echoTables=True)
case('scheme_bigquery', simple([tbl('t')]), args=['out', 'bigquery://proj/ds?credentials={{W}}/home/creds.json'])
case('gac_param', simple([tbl('t')]), args=['out', 'bq://proj/ds?google_application_credentials={{W}}/home/creds.json'])
case('gac_env', simple([tbl('t')]), args=['out', 'bq://proj/ds'], env={'GOOGLE_APPLICATION_CREDENTIALS': '{{W}}/home/creds.json'})
case('quota_project', simple([tbl('t')]), files={'home/creds.json': '{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","quota_project_id":"billing-proj"}'})
case('quota_env', simple([tbl('t')]), env={'GOOGLE_CLOUD_QUOTA_PROJECT': 'qp-env'})
many = [tbl(f't{i:04d}') for i in range(120)]
case('many_tables', [R(ds_uri(), DS)] + [R(list_uri(tok=('' if k == 0 else f'tok{k}')), {'tables': [ref(t['tableReference']['tableId']) for t in many[k*50:(k+1)*50]], **({'nextPageToken': f'tok{k+1}'} if k < 2 else {})}) for k in range(3)] + [R(tbl_uri(t['tableReference']['tableId']), t) for t in many])

# --- errors (no retry) ---
nf = {'error': {'code': 404, 'message': 'Not found: Dataset proj:ds', 'errors': [{'message': 'Not found: Dataset proj:ds', 'domain': 'global', 'reason': 'notFound'}], 'status': 'NOT_FOUND'}}
case('dataset_404', [R(ds_uri(), nf, 404)])
case('dataset_403_details', [R(ds_uri(), {'error': {'code': 403, 'message': 'Access Denied: Dataset proj:ds: Permission bigquery.datasets.get denied', 'errors': [{'message': 'Access Denied', 'domain': 'global', 'reason': 'accessDenied'}], 'status': 'PERMISSION_DENIED', 'details': [{'@type': 'type.googleapis.com/google.rpc.ErrorInfo', 'reason': 'ACCESS_DENIED', 'metadata': {'permission': 'bigquery.datasets.get', 'z': '<&>'}}, {'n': [1.5, 1e-9, 100, True, None]}]}}, 403)])
case('error_multi', [R(ds_uri(), DS), R(list_uri(), {'error': {'code': 400, 'message': 'Invalid', 'errors': [{'reason': 'invalid', 'message': 'a'}, {'reason': 'invalidQuery', 'message': 'b'}]}}, 400)])
case('error_array', [R(ds_uri(), '[{"error":{"code":401,"message":"Request had invalid authentication credentials.","status":"UNAUTHENTICATED"}}]', 401)])
case('error_plain', [R(ds_uri(), 'Forbidden\n', 403, headers={'Content-Type': 'text/html'})])
case('error_empty', [R(ds_uri(), '', 418)])
case('error_code_mismatch', [R(ds_uri(), {'error': {'code': 409, 'message': 'conflict'}}, 400)])
case('error_trim', [R(ds_uri(), {'error': {'message': '  spaced message \n\t'}}, 400)])
case('status304', [R(ds_uri(), '', 304)])
case('table_404', [R(ds_uri(), DS), R(list_uri(), {'tables': [ref('gone')]}), R(tbl_uri('gone'), nf, 404)])
case('redirect_no_location', [R(ds_uri(), 'moved', 302)])
# --- retries ---
case('retry_500', [R(ds_uri(), 'oops', 500, times=1), R(ds_uri(), DS), R(list_uri(), {'tables': []})])
case('retry_503_backend', [R(ds_uri(), {'error': {'code': 503, 'message': 'backend', 'errors': [{'reason': 'backendError', 'message': 'backend'}]}}, 503, times=2), R(ds_uri(), DS), R(list_uri(), {'tables': []})])
case('retry_rate_400', [R(ds_uri(), DS), R(list_uri(), {'error': {'code': 400, 'message': 'rate', 'errors': [{'reason': 'rateLimitExceeded', 'message': 'rate'}]}}, 400, times=1), R(list_uri(), {'tables': [ref('t')]}), R(tbl_uri('t'), '', 502, times=1), R(tbl_uri('t'), tbl('t'))])
case('retry_jsoncode', [R(ds_uri(), {'error': {'code': 504, 'message': 'gw'}}, 400, times=1), R(ds_uri(), DS), R(list_uri(), {'tables': []})])
case('no_retry_429', [R(ds_uri(), {'error': {'code': 429, 'message': 'quota', 'errors': [{'reason': 'quotaExceeded', 'message': 'quota'}]}}, 429)])
case('truncated_retry', [R(ds_uri(), json.dumps(DS), 200, action='truncate', times=1), R(ds_uri(), DS), R(list_uri(), {'tables': []})])
case('truncated_error', [R(ds_uri(), json.dumps(DS), 500, action='truncate', times=1), R(ds_uri(), DS), R(list_uri(), {'tables': []})])
case('conn_close', [R(ds_uri(), '', action='close', times=1), R(ds_uri(), DS), R(list_uri(), {'tables': []})])
# --- bodies tbls cannot use ---
case('json_syntax', [R(ds_uri(), '{"id": "x",}')])
case('json_trailing', [R(ds_uri(), '{} {}')])
case('json_type_ds', [R(ds_uri(), {'description': 5})])
case('json_type_list', [R(ds_uri(), DS), R(list_uri(), {'tables': [{'tableReference': {'tableId': 7}}]})])
case('json_type_table', [R(ds_uri(), DS), R(list_uri(), {'tables': [ref('t')]}), R(tbl_uri('t'), '{"schema":{"fields":[{"name":"a","fields":[{"mode":["x"]}]}]}}')])
case('json_quoted_int', [R(ds_uri(), DS), R(list_uri(), {'tables': [ref('t')]}), R(tbl_uri('t'), '{"numRows":"12a"}')])
case('json_html_body', [R(ds_uri(), '<html>hi</html>')])
case('access_invalid', [R(ds_uri(), dict(DS, access=[{'role': 'READER', 'specialGroup': 'projectReaders'}, {'role': 'WRITER'}]))])
case('access_ok', [R(ds_uri(), dict(DS, access=[{'role': 'READER', 'view': {'projectId': 'p', 'datasetId': 'd', 'tableId': 't'}}, {'iamMember': 'x'}, {'routine': {}}, {'dataset': {'dataset': {'projectId': 'p', 'datasetId': 'd'}, 'targetTypes': ['VIEWS']}}, {'domain': 'example.com'}, {'groupByEmail': 'g@x'}])), R(list_uri(), {'tables': []})])
case('bigtable_b64', [R(ds_uri(), DS), R(list_uri(), {'tables': [ref('t')]}), R(tbl_uri('t'), tbl('t', externalDataConfiguration={'bigtableOptions': {'columnFamilies': [{'columns': [{'qualifierEncoded': 'YWJ=j'}]}]}}))])
case('dp_bad_float', [R(ds_uri(), DS), R(list_uri(), {'tables': [ref('t')]}), R(tbl_uri('t'), tbl('t', view={'query': 'q', 'privacyPolicy': {'differentialPrivacyPolicy': {'deltaBudget': 'x'}}}))])
case('gzip_body', [R(ds_uri(), DS), R(list_uri(), {'tables': []})])
# --- auth ---
case('token_invalid_grant', simple([tbl('t')]), token={'status': 400, 'body': '{"error":"invalid_grant","error_description":"Bad Request"}'})
case('token_500', simple([tbl('t')]), token={'status': 500, 'body': 'internal'}, timeout=120)
case('creds_missing_file', simple([tbl('t')]), args=['out', 'bq://proj/ds?creds={{W}}/home/nope.json'])
case('creds_bad_json', simple([tbl('t')]), files={'home/creds.json': '{"type":'})
case('universe_mismatch', simple([tbl('t')]), env={'GOOGLE_CLOUD_UNIVERSE_DOMAIN': 'example.com'})
case('universe_match', [R(ds_uri(), DS), R(list_uri(), {'tables': []})], env={'GOOGLE_CLOUD_UNIVERSE_DOMAIN': 'example.com'}, files={'home/creds.json': '{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"example.com"}'})
case('gac_json_bad', simple([tbl('t')]), args=['out', 'bq://proj/ds'], env={'GOOGLE_APPLICATION_CREDENTIALS_JSON': '{"type":"authorized_user"}'})
case('impersonate_bad_lifetime', simple([tbl('t')]), env={'GOOGLE_IMPERSONATE_SERVICE_ACCOUNT': 'sa@p.iam.gserviceaccount.com', 'GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME': 'abc'})

for n, c in cases.items():
    json.dump(c, open(os.path.join(OUT, n + '.json'), 'w'), indent=1)
print(len(cases))
