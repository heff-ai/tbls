#!/usr/bin/env python3
"""Build mock scenarios that reproduce sample/databricks and sample/databricks_nested_types."""
import json
BASE = {
 "self_url": "https://dbc-mock.cloud.databricks.com",
 "host_metadata": {"status": 404, "body": ""},
 "feature_flags": {"status": 200, "body": {"flags": [{"name": "databricks.partnerplatform.clientConfigsFeatureFlags.enableTelemetryForGoDriver", "value": "false"}], "ttl_seconds": 900}},
}
def common(version, catalog, schema):
    return [
      {"match":"SELECT VERSION()","columns":[["version()","STRING"]],"rows":[[version]]},
      {"match":"SELECT current_catalog()","columns":[["current_catalog()","STRING"]],"rows":[[catalog]]},
      {"match":"SELECT current_schema()","columns":[["current_schema()","STRING"]],"rows":[[schema]]},
    ]
TCOLS=[["table_schema","STRING"],["table_name","STRING"],["table_type","STRING"],["table_comment","STRING"]]
CCOLS=[["table_name","STRING"],["column_name","STRING"],["data_type","STRING"],["is_nullable","STRING"],["column_default","STRING"],["column_comment","STRING"]]
KCOLS=[["table_name","STRING"],["constraint_name","STRING"],["constraint_type","STRING"],["constraint_columns","ARRAY<STRING>"],["referenced_table_name","STRING"],["referenced_columns","ARRAY<STRING>"]]
RCOLS=[["constraint_name","STRING"],["table_name","STRING"],["column_name","STRING"],["unique_constraint_catalog","STRING"],["unique_constraint_schema","STRING"],["unique_constraint_name","STRING"],["referenced_table_name","STRING"],["referenced_column_name","STRING"],["ordinal_position","INT"]]

def tpch():
    s = json.load(open('/home/user/tbls/sample/databricks/schema.json'))
    cat, sch = 'workspace', 'tpch_sf1'
    q = common(s['driver']['database_version'], cat, sch)
    q.append({"match":"FROM system.information_schema.tables","columns":TCOLS,
              "rows":[[sch,t['name'],t.get('type','MANAGED'),t.get('comment','')] for t in s['tables']]})
    rows=[]
    for t in s['tables']:
        for c in t['columns']:
            rows.append([t['name'],c['name'],c['type'],"YES" if c['nullable'] else "NO",c.get('default'),c.get('comment')])
    q.append({"match":"FROM system.information_schema.columns","columns":CCOLS,"rows":rows})
    krows=[]; pk={}
    for t in s['tables']:
        for k in sorted(t.get('constraints',[]), key=lambda k:k['name']):
            krows.append([t['name'],k['name'],k['type'],k.get('columns',[]),k.get('referenced_table',''),k.get('referenced_columns',[])])
            if k['type']=='PRIMARY KEY': pk[t['name']]=k['name']
    q.append({"match":"FROM system.information_schema.table_constraints","columns":KCOLS,"rows":krows})
    rrows=[]
    for t in s['tables']:
        for k in t.get('constraints',[]):
            if k['type']!='FOREIGN KEY': continue
            rel=[r for r in s['relations'] if r['table']==t['name'] and r['parent_table']==k['referenced_table']][0]
            for i,(c,pc) in enumerate(zip(rel['columns'],rel['parent_columns'])):
                rrows.append([k['name'],t['name'],c,cat,sch,pk[k['referenced_table']],k['referenced_table'],pc,i+1])
    rrows.sort(key=lambda r:(r[0],r[8]))
    q.append({"match":"FROM system.information_schema.referential_constraints","columns":RCOLS,"rows":rrows})
    return dict(BASE, queries=q)

SPARK = {"STRING":"string","DOUBLE":"double","INTEGER":"integer","TIMESTAMP":"timestamp","DECIMAL(10,2)":"decimal(10,2)","DECIMAL":"decimal(10,2)"}
def nested():
    s = json.load(open('/home/user/tbls/sample/databricks_nested_types/schema.json'))
    cat, sch = 'workspace', 'nesting_examples'
    t = s['tables'][0]
    cols = t['columns']
    def children(prefix):
        out=[]
        for c in cols:
            n=c['name']
            if n.startswith(prefix+'.') and '.' not in n[len(prefix)+1:]:
                out.append(c)
        return out
    def dtype(c):
        ty=c['type']
        if ty=='STRUCT':
            return {"type":"struct","fields":[field(x) for x in children(c['name'])]}
        if ty=='ARRAY(STRUCT)':
            return {"type":"array","elementType":{"type":"struct","fields":[field(x) for x in children(c['name'])]},"containsNull":True}
        if ty.startswith('ARRAY('):
            return {"type":"array","elementType":SPARK[ty[6:-1]],"containsNull":True}
        if ty.startswith('MAP('):
            k,v=ty[4:-1].split(', ')
            return {"type":"map","keyType":SPARK[k],"valueType":SPARK[v],"valueContainsNull":True}
        return SPARK[ty]
    def field(c):
        return {"name":c['name'].split('.')[-1],"type":dtype(c),"nullable":c['nullable'],"metadata":{"comment":c['comment']}}
    top=[c for c in cols if '.' not in c['name']]
    q = common(s['driver']['database_version'], cat, sch)
    q.append({"match":"FROM system.information_schema.tables","columns":TCOLS,"rows":[[sch,t['name'],t['type'],t['comment']]]})
    def dt(c):
        ty=c['type']
        if ty.startswith('ARRAY'): return 'ARRAY'
        if ty.startswith('MAP'): return 'MAP'
        return ty
    q.append({"match":"FROM system.information_schema.columns","columns":CCOLS,
              "rows":[[t['name'],c['name'],dt(c),"YES" if c['nullable'] else "NO",None,c['comment']] for c in top]})
    q.append({"match":"FROM system.information_schema.table_constraints","columns":KCOLS,"rows":[]})
    q.append({"match":"FROM system.information_schema.referential_constraints","columns":RCOLS,"rows":[]})
    rest_cols=[]
    for i,c in enumerate(top):
        f=field(c)
        tn=dt(c)
        type_text = tn.lower()
        rest_cols.append({"name":c['name'],"type_text":type_text,"type_name":("INT" if tn=="INTEGER" else tn),"position":i,
                          "type_precision":0,"type_scale":0,"type_json":json.dumps(f,separators=(',',':')),"nullable":c['nullable'],"comment":c['comment']})
    body={"name":t['name'],"catalog_name":cat,"schema_name":sch,"table_type":"MANAGED","data_source_format":"DELTA",
          "columns":rest_cols,"full_name":f"{cat}.{sch}.{t['name']}","comment":t['comment']}
    return dict(BASE, queries=q, tables={f"{cat}.{sch}.{t['name']}":{"status":200,"body":body}})

json.dump(tpch(), open('scen/sample_tpch.json','w'), indent=1)
json.dump(nested(), open('scen/sample_nested.json','w'), indent=1)
