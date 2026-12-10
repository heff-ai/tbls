#!/usr/bin/env python3
"""Builds fake-server scenarios serving the schemas recorded in sample/bigquery_*/ (the docs
tbls generated from the live public datasets): dataset description/labels, tables, column
types/modes/descriptions, nested RECORD fields, view queries, table labels."""
import json, os, re, sys

SAMPLE = '/home/user/tbls/sample'
CREDS = '{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}'

def cells(line):
    # split a markdown table row on unescaped pipes
    parts = re.split(r'(?<!\\)\|', line.strip())
    return [p.strip() for p in parts[1:-1]]

def unbr(s):
    return s.replace('<br />', '\n').replace('\\|', '|')

def build(name, project, dataset, desc_variant):
    d = os.path.join(SAMPLE, name)
    readme = open(os.path.join(d, 'README.md')).read()
    m = re.search(r'## Description\n\n(.*?)\n\n## ', readme, re.S)
    ddesc = m.group(1).replace('  \n', '\n') if m else ''
    if desc_variant:
        ddesc += '\n'
    labels = re.findall(r'`([^`]*)`', re.search(r'## Labels\n\n(.*?)\n', readme).group(1)) if '## Labels' in readme else []
    tables = []
    rows = readme.split('## Tables')[1].split('\n')
    hdr = None
    for line in rows:
        if line.startswith('| Name'):
            hdr = cells(line); continue
        if line.startswith('| [') and hdr:
            c = dict(zip(hdr, cells(line)))
            tname = re.match(r'\[(.*?)\]', c['Name']).group(1)
            tl = re.findall(r'`([^`]*)`', c.get('Labels', ''))
            tables.append({'name': tname, 'desc': unbr(c['Description']), 'type': c['Type'], 'labels': tl})
    ds = {'kind': 'bigquery#dataset', 'id': f'{project}:{dataset}', 'datasetReference': {'projectId': project, 'datasetId': dataset},
          'description': ddesc, 'labels': {l.split(':', 1)[0]: l.split(':', 1)[1] for l in labels}, 'location': 'US',
          'access': [{'role': 'READER', 'specialGroup': 'allAuthenticatedUsers'}, {'role': 'OWNER', 'userByEmail': 'owner@example.com'}],
          'creationTime': '1600000000000', 'lastModifiedTime': '1650000000000', 'etag': 'abc==', 'type': 'DEFAULT'}
    routes = [{'uri': f'/bigquery/v2/projects/{project}/datasets/{dataset}?alt=json&prettyPrint=false', 'body': json.dumps(ds)}]
    tl = {'kind': 'bigquery#tableList', 'etag': 'e', 'totalItems': len(tables), 'tables': []}
    for t in tables:
        tl['tables'].append({'kind': 'bigquery#table', 'id': f'{project}:{dataset}.{t["name"]}',
            'tableReference': {'projectId': project, 'datasetId': dataset, 'tableId': t['name']}, 'type': t['type'], 'creationTime': '1600000000000',
            **({'labels': {l.split(':', 1)[0]: l.split(':', 1)[1] for l in t['labels']}} if t['labels'] else {})})
        md = open(os.path.join(d, t['name'] + '.md')).read()
        fields = []
        byname = {}
        for line in md.split('## Columns')[1].split('\n'):
            if not line.startswith('| ') or line.startswith('| Name') or line.startswith('| ----'):
                if line.startswith('## '): break
                continue
            c = dict(zip(['Name', 'Type', 'Default', 'Nullable', 'Children', 'Parents', 'Description'], cells(line)))
            f = {'name': c['Name'].split('.')[-1], 'type': c['Type'], 'mode': 'NULLABLE' if c['Nullable'] == 'true' else 'REQUIRED'}
            if c['Description']:
                f['description'] = unbr(c['Description'])
            parent = c['Name'].rsplit('.', 1)[0] if '.' in c['Name'] else None
            if parent:
                byname[parent].setdefault('fields', []).append(f)
                byname[parent]['mode'] = 'REPEATED' if byname[parent]['mode'] == 'NULLABLE' else byname[parent]['mode']
            else:
                fields.append(f)
            byname[c['Name']] = f
        tb = {'kind': 'bigquery#table', 'etag': 'x', 'id': f'{project}:{dataset}.{t["name"]}', 'selfLink': f'https://bigquery.googleapis.com/bigquery/v2/projects/{project}/datasets/{dataset}/tables/{t["name"]}',
              'tableReference': {'projectId': project, 'datasetId': dataset, 'tableId': t['name']}, 'schema': {'fields': fields},
              'numBytes': '123456', 'numLongTermBytes': '0', 'numRows': '1000', 'creationTime': '1600000000000', 'expirationTime': None,
              'lastModifiedTime': '1650000000000', 'type': t['type'], 'location': 'US', 'numTotalLogicalBytes': '123456'}
        if t['desc']:
            tb['description'] = t['desc']
        if t['labels']:
            tb['labels'] = {l.split(':', 1)[0]: l.split(':', 1)[1] for l in t['labels']}
        m = re.search(r'```sql\n(.*?)\n```', md, re.S)
        if t['type'] == 'VIEW' and m:
            tb['view'] = {'query': m.group(1), 'useLegacySql': False}
            del tb['numBytes']; del tb['numRows']
        else:
            tb['timePartitioning'] = {'type': 'MONTH', 'field': 'block_timestamp_month'} if 'block_timestamp_month' in md else None
            tb['clustering'] = {'fields': ['block_timestamp']} if 'block_timestamp_month' in md else None
        tb = {k: v for k, v in tb.items() if v is not None}
        routes.append({'uri': f'/bigquery/v2/projects/{project}/datasets/{dataset}/tables/{t["name"]}?alt=json&prettyPrint=false', 'body': json.dumps(tb)})
    # two pages: first page with half the tables
    half = len(tl['tables']) // 2
    p1 = dict(tl, tables=tl['tables'][:half], nextPageToken='page2token==')
    p2 = dict(tl, tables=tl['tables'][half:])
    routes.insert(1, {'uri': f'/bigquery/v2/projects/{project}/datasets/{dataset}/tables?alt=json&pageToken=&prettyPrint=false', 'body': json.dumps(p1)})
    routes.insert(2, {'uri': f'/bigquery/v2/projects/{project}/datasets/{dataset}/tables?alt=json&pageToken=page2token%3D%3D&prettyPrint=false', 'body': json.dumps(p2)})
    return {'routes': routes}

out = sys.argv[1]
variant = False
mermaid = len(sys.argv) <= 2 or sys.argv[2] != 'svg'
for name, project, dataset, cfg in [('bigquery_crypto_zcash', 'bigquery-public-data', 'crypto_zcash', '/home/user/tbls/testdata/crypto_zcash_tbls.yml'),
                                   ('bigquery_census_bureau_international', 'bigquery-public-data', 'census_bureau_international', None)]:
    scen = build(name, project, dataset, variant)
    files = {'home/creds.json': CREDS}
    args = ['doc', f'bq://{project}/{dataset}?creds={{{{W}}}}/home/creds.json', 'out']
    files['cfg.yml'] = (open(cfg).read() if cfg else '') + ('\ner:\n  format: mermaid\n' if mermaid else '')
    args += ['-c', '{{W}}/cfg.yml']
    json.dump({'name': 'sample_' + dataset, 'scenario': scen, 'files': files, 'args': args}, open(os.path.join(out, f'sample_{dataset}.json'), 'w'), indent=1)
    jargs = ['out', args[1]] + args[3:]
    json.dump({'name': 'sample_json_' + dataset, 'scenario': scen, 'files': files, 'args': jargs}, open(os.path.join(out, f'sample_json_{dataset}.json'), 'w'), indent=1)
