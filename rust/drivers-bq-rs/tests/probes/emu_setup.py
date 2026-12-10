#!/usr/bin/env python3
"""Adds what emu_data.yaml cannot express to a running goccy/bigquery-emulator: the view
`ds.user_names` (made by DDL) and the table `ds.described` (description, labels, column
description). The emulator was started with
  docker run -d -p 19050:9050 -v $PWD:/data ghcr.io/goccy/bigquery-emulator:latest \
      --project=proj --data-from-yaml=/data/emu_data.yaml
usage: emu_setup.py http://127.0.0.1:19050"""
import json, sys, urllib.request

B = sys.argv[1].rstrip('/') + '/bigquery/v2/projects/proj'


def call(method, path, body):
    r = urllib.request.Request(B + path, method=method, data=json.dumps(body).encode(),
                               headers={'content-type': 'application/json'})
    return json.loads(urllib.request.urlopen(r).read() or b'{}')


call('POST', '/queries', {'query': 'CREATE VIEW ds.user_names AS SELECT u.id, u.name FROM ds.users u '
                                   'JOIN ds.orders o ON o.user_id = u.id', 'useLegacySql': False})
call('POST', '/datasets/ds/tables', {
    'tableReference': {'projectId': 'proj', 'datasetId': 'ds', 'tableId': 'described'},
    'description': 'a described table\nline 2', 'labels': {'team': 'data', 'env': 'dev'},
    'schema': {'fields': [{'name': 'a', 'type': 'STRING', 'description': 'col A'},
                          {'name': 'b', 'type': 'INTEGER', 'mode': 'REQUIRED'}]}})
print('ok')
