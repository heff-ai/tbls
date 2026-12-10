#!/usr/bin/env python3
"""Variation scenarios: (name, scenario, dsn, env). Writes scen/m_*.json and cases.json."""
import json, copy
basic = json.load(open('scen/basic.json'))
H = "dbc-mock.cloud.databricks.com"
P = "/sql/1.0/warehouses/abc"
def dsn(q, host=H, port=":443", path=P):
    return f"databricks://{host}{port}{path}?{q}"
PAT_S = "catalog=workspace&schema=tpch&token=dapi123"
PAT_C = "catalog=workspace&token=dapi123"
M2M_S = "catalog=workspace&schema=tpch&client_id=cid&client_secret=csec"
cases = []
def add(name, scen, d, env=None):
    json.dump(scen, open(f'scen/m_{name}.json','w'), indent=1)
    cases.append({"name": name, "scenario": f"scen/m_{name}.json", "dsn": d, "env": env or {}})

def q(scen, match):
    for x in scen['queries']:
        if x['match'] == match: return x
    raise KeyError(match)

add("basic", basic, dsn(PAT_S))
add("agent_env", basic, dsn(PAT_S), {"CLAUDECODE": "1"})
# catalog mode
cm = copy.deepcopy(basic)
q(cm,"FROM system.information_schema.tables")['rows'] = [["tpch","nation","MANAGED","Nations"],["tpch","region","MANAGED",""],["other","v1","VIEW","a view"]]
q(cm,"FROM system.information_schema.columns")['columns'] = [["table_schema","STRING"]] + q(basic,"FROM system.information_schema.columns")['columns']
q(cm,"FROM system.information_schema.columns")['rows'] = [["tpch","nation","N_NATIONKEY","LONG","NO",None,"key"],["tpch","nation","N_REGIONKEY","LONG","YES",None,None],["tpch","region","R_REGIONKEY","LONG","NO","0","r"],["other","v1","1","INT","YES",None,""]]
q(cm,"FROM system.information_schema.table_constraints")['columns'] = [["table_schema","STRING"],["table_name","STRING"],["constraint_name","STRING"],["constraint_type","STRING"],["constraint_columns","ARRAY<STRING>"],["referenced_table_schema","STRING"],["referenced_table_name","STRING"],["referenced_columns","ARRAY<STRING>"]]
q(cm,"FROM system.information_schema.table_constraints")['rows'] = [["tpch","nation","nation_fk","FOREIGN KEY",["N_REGIONKEY"],"tpch","region",["R_REGIONKEY"]],["tpch","nation","nation_pk","PRIMARY KEY",["N_NATIONKEY"],"","",[]],["tpch","region","region_pk","primary key",["R_REGIONKEY"],"","",[]],["tpch","region","region_chk","CHECK",[],"","",[]]]
q(cm,"FROM system.information_schema.referential_constraints")['columns'] = [["constraint_name","STRING"],["table_schema","STRING"],["table_name","STRING"],["column_name","STRING"],["unique_constraint_catalog","STRING"],["unique_constraint_schema","STRING"],["unique_constraint_name","STRING"],["referenced_table_schema","STRING"],["referenced_table_name","STRING"],["referenced_column_name","STRING"],["ordinal_position","INT"]]
q(cm,"FROM system.information_schema.referential_constraints")['rows'] = [["nation_fk","tpch","nation","N_REGIONKEY","workspace","tpch","region_pk","tpch","region","R_REGIONKEY",1]]
add("catalog_mode", cm, dsn(PAT_C))
# column-based results everywhere
cb = copy.deepcopy(basic)
for x in cb['queries']: x['format'] = 'columns'
add("columns_format", cb, dsn(PAT_S))
# polling + paged fetch + metadata RPC
pl = copy.deepcopy(basic)
for x in pl['queries']: x['mode'] = 'poll'; x['page_size'] = 2
add("poll_paged", pl, dsn(PAT_S))
pl2 = copy.deepcopy(pl)
for x in pl2['queries']: x['format'] = 'columns'
add("poll_paged_columns", pl2, dsn(PAT_S))
do = copy.deepcopy(basic)
for x in do['queries']: x['mode'] = 'direct_open'
add("direct_open", do, dsn(PAT_S))
dp = copy.deepcopy(basic)
for x in dp['queries']: x['mode'] = 'direct_paged'; x['page_size'] = 1
add("direct_paged", dp, dsn(PAT_S))
cf = copy.deepcopy(basic)
q(cf,"FROM system.information_schema.columns")['format'] = 'cloud'
q(cf,"FROM system.information_schema.columns")['page_size'] = 2
q(cf,"FROM system.information_schema.table_constraints")['format'] = 'cloud'
cf['unordered'] = True
add("cloudfetch", cf, dsn(PAT_S))
# protocol versions
for v in [42241, 42244, 42247]:
    pv = copy.deepcopy(basic); pv['open_session'] = {"protocol": v}
    if v < 42245:
        for x in pv['queries']: x['format'] = 'columns'
    add(f"protocol_{v}", pv, dsn(PAT_S))
# errors
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.tables")['status_error'] = "[TABLE_OR_VIEW_NOT_FOUND] The table or view `system`.`information_schema`.`tables` cannot be found. SQLSTATE: 42P01"
add("err_exec_status", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.columns")['op_error'] = ["ERROR_STATE", "[INSUFFICIENT_PERMISSIONS] Insufficient privileges"]
add("err_direct_op_state", e, dsn(PAT_S))
e = copy.deepcopy(basic); x=q(e,"FROM system.information_schema.columns"); x['op_error'] = ["CANCELED_STATE", "cancelled"]; x['mode']='poll'
add("err_poll_op_state", e, dsn(PAT_S))
e = copy.deepcopy(basic); e['open_session'] = {"status_code": 3, "error_message": "PERMISSION_DENIED: User does not have permission CAN_USE on warehouse", "sql_state": "42501"}
add("err_open_session_status", e, dsn(PAT_S))
e = copy.deepcopy(basic); e['http_failures'] = {"OpenSession": [401]}
add("err_open_session_401", e, dsn(PAT_S))
e = copy.deepcopy(basic); e['http_failures'] = {"OpenSession": [503, 503]}
add("retry_open_session_503", e, dsn(PAT_S))
e = copy.deepcopy(basic); e['http_failures'] = {"ExecuteStatement": [500]}
add("err_execute_500", e, dsn(PAT_S))
e = copy.deepcopy(pl); e['http_failures'] = {"GetOperationStatus": [503]}
add("retry_poll_503", e, dsn(PAT_S))
e = copy.deepcopy(pl); e['http_failures'] = {"FetchResults": [404]}
add("err_fetch_404", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"SELECT VERSION()")['rows'] = [[None]]
add("err_version_null", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"SELECT VERSION()")['rows'] = []
add("err_version_norows", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.tables")['rows'][1][2] = None
add("err_tables_null_type", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.referential_constraints")['rows'].insert(0, ["a_fk","nation","N_REGIONKEY","workspace","tpch","region_pk","region","R_REGIONKEY",None])
add("relations_scan_error_skipped", e, dsn(PAT_S))
add("err_dsn_no_port", basic, dsn(PAT_S, port=""))
add("err_dsn_no_path", basic, dsn(PAT_S, path=""))
e = copy.deepcopy(basic); e['feature_flags'] = {"status": 500, "body": "boom"}
add("feature_flags_500", e, dsn(PAT_S))
e = copy.deepcopy(basic); e['open_session'] = {"status_code": 1}
add("open_session_with_info", e, dsn(PAT_S))
e = copy.deepcopy(basic); e['host_metadata'] = {"status": 200, "body": {"oidc_endpoint": "https://dbc-mock.cloud.databricks.com/oidc", "workspace_id": "1234"}}
add("host_metadata_ok", e, dsn(PAT_S))
# OAuth M2M (databricks-sql-go)
m = copy.deepcopy(basic)
m['openid'] = {"status": 200, "body": {"issuer": "https://dbc-mock.cloud.databricks.com/oidc", "token_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/token", "authorization_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/authorize"}}
m['token'] = {"status": 200, "body": {"access_token": "m2m-token", "token_type": "Bearer", "expires_in": 3600, "scope": "all-apis"}}
m['oauth_server'] = {"status": 200, "body": {"authorization_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/authorize", "token_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/token"}}
m['token_sdk'] = {"status": 200, "body": {"access_token": "sdk-token", "token_type": "Bearer", "expires_in": 3600}}
add("m2m", m, dsn(M2M_S))
mm = copy.deepcopy(m); mm['token'] = {"status": 401, "body": {"error": "invalid_client", "error_description": "Client authentication failed"}}
add("m2m_token_401", mm, dsn(M2M_S))
mm = copy.deepcopy(m); mm['openid'] = {"status": 404, "body": "not here", "content_type": "text/plain"}
add("m2m_discovery_404", mm, dsn(M2M_S))
mm = copy.deepcopy(m); mm['token'] = {"status": 200, "body": "access_token=form-token&token_type=bearer&expires_in=60", "content_type": "application/x-www-form-urlencoded"}
add("m2m_form_token", mm, dsn(M2M_S))
add("m2m_unknown_cloud", m, dsn(M2M_S, host="dbc-mock.example.com"))
ms = copy.deepcopy(m); del ms['oauth_server']
add("unsupported_sdk_m2m_chain", ms, dsn(M2M_S))
add("m2m_azure", m, dsn(M2M_S, host="adb-12.azuredatabricks.net"))
# nested types (SDK)
nested = json.load(open('scen/sample_nested.json'))
add("nested", nested, dsn("catalog=workspace&schema=nesting_examples&token=dapi123"))
nn = copy.deepcopy(nested); nn['tables'] = {}
add("nested_table_404", nn, dsn("catalog=workspace&schema=nesting_examples&token=dapi123"))
nm = copy.deepcopy(nested); nm.update({k: m[k] for k in ('openid','token','oauth_server','token_sdk')})
add("nested_m2m", nm, dsn("catalog=workspace&schema=nesting_examples&client_id=cid&client_secret=csec"))
nh = copy.deepcopy(nested); nh['host_metadata'] = {"status": 200, "body": {"workspace_id": "987", "oidc_endpoint": "https://dbc-mock.cloud.databricks.com/oidc"}}
add("nested_host_metadata", nh, dsn("catalog=workspace&schema=nesting_examples&token=dapi123"))
# nested in catalog mode with odd type_json variants
nv = copy.deepcopy(nested)
q(nv,"FROM system.information_schema.columns")['columns'] = [["table_schema","STRING"]] + q(nested,"FROM system.information_schema.columns")['columns']
q(nv,"FROM system.information_schema.columns")['rows'] = [["nesting_examples"]+r for r in q(nested,"FROM system.information_schema.columns")['rows']] + [["nesting_examples","orders","weird1","STRUCT","YES",None,None],["nesting_examples","orders","weird2","map","YES",None,None],["nesting_examples","orders","weird3","ARRAY","YES",None,None],["nesting_examples","orders","weird4","STRUCT","YES",None,None],["nesting_examples","orders","weird5","STRUCT","YES",None,None]]
q(nv,"FROM system.information_schema.tables")['rows'] = [["nesting_examples","orders","MANAGED","x"]]
for k in ("FROM system.information_schema.table_constraints","FROM system.information_schema.referential_constraints"):
    q(nv,k)['columns'] = q(cm,k)['columns']
body = nv['tables']['workspace.nesting_examples.orders']['body']
body['columns'] += [
  {"name":"weird1","type_name":"STRUCT","type_json":"null"},
  {"name":"weird2","type_name":"map","type_json":"{\"type\":{\"type\":\"map\",\"keyType\":{\"type\":\"struct\",\"fields\":[]},\"valueType\":\"long\"}}"},
  {"name":"weird3","type_name":"ARRAY","type_json":"{\"type\":{\"type\":\"array\",\"elementType\":{\"type\":\"array\",\"elementType\":{\"type\":\"struct\",\"fields\":[{\"name\":\"x\",\"type\":\"int\",\"nullable\":false},{\"name\":\"\",\"type\":\"int\"},7]}}},\"nullable\":false}"},
  {"name":"weird4","type_name":"STRUCT","type_json":"[1,2]"},
  {"name":"weird5","type_name":"STRUCT","type_json":"{\"type\":{\"fields\":[{\"name\":\"a<&>\",\"type\":5,\"metadata\":{\"comment\":\"c\\u0000d\"}}],\"type\":\"struct\"},\"type\":\"struct\"}"},
  {"name":"weird1","type_name":"STRING","type_json":"{\"type\":\"struct\"}"}
]
nv['tables'] = {"workspace.nesting_examples.orders": nv['tables']['workspace.nesting_examples.orders']}
add("nested_catalog_variants", nv, dsn("catalog=workspace&token=dapi123"))
json.dump(cases, open('cases.json','w'), indent=1)
print(len(cases))
# --- more edge cases
e = copy.deepcopy(basic); e['feature_flags'] = {"status": 200, "body": {"flags": [{"name": "databricks.partnerplatform.clientConfigsFeatureFlags.enableTelemetryForGoDriver", "value": "true"}]}}
add("unsupported_telemetry_enabled", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"SHOW CREATE TABLE")['status_error'] = "[TABLE_OR_VIEW_NOT_FOUND] v1 vanished"
add("err_show_create", e, dsn(PAT_S))
e = copy.deepcopy(basic)
q(e,"FROM system.information_schema.tables")['rows'] = [["tpch","t-ü","MANAGED","comment <b>&amp; \"q\" ünï"],["tpch","t2","EXTERNAL",""]]
q(e,"FROM system.information_schema.columns")['rows'] = [["t-ü","a&b","STRING","YES","'x'","c<1>"],["t-ü","c,d","INT","no",None,None],["t-ü","q\"q","STRING","YES",None,"ü"],["t2","id","BIGINT","NO",None,""]]
q(e,"FROM system.information_schema.table_constraints")['rows'] = [["t-ü","pk","PRIMARY KEY",["a&b","c,d","q\"q"],"",[]],["t-ü","fk","FOREIGN KEY",["a&b"],"t2",["id"]],["t2","fk2","FOREIGN KEY",["id"],"",[]],["t2","u1","UNIQUE",[None,"id"],"",[]]]
q(e,"FROM system.information_schema.referential_constraints")['rows'] = [["fk","t-ü","a&b","workspace","tpch","t2_pk","t2","id",1],["fk","t-ü","missing","workspace","tpch","t2_pk","t2","nope",2]]
add("special_chars", e, dsn(PAT_S))
e = copy.deepcopy(e)
for x in e['queries']: x['format'] = 'columns'
add("special_chars_columns", e, dsn(PAT_S))
e = copy.deepcopy(basic)
for k in ("FROM system.information_schema.tables","FROM system.information_schema.columns","FROM system.information_schema.table_constraints","FROM system.information_schema.referential_constraints"):
    q(e,k)['rows'] = []
add("empty_schema", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.referential_constraints")['rows'] = [["nation_fk","nation","N_REGIONKEY","workspace","other","region_pk","elsewhere","R_REGIONKEY",1]]
add("unsupported_fk_unknown_parent", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.referential_constraints")['rows'] = [["nation_fk","nation","nope","workspace","other","region_pk","elsewhere","R_REGIONKEY",1]]
add("fk_unknown_parent_no_column", e, dsn(PAT_S))
e = copy.deepcopy(basic)
q(e,"FROM system.information_schema.tables")['rows'].append(["tpch","nation","MANAGED","dup"])
add("duplicate_table_name", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.columns")['rows'][0][2] = None
add("err_columns_null_type", e, dsn(PAT_S))
e = copy.deepcopy(basic); q(e,"FROM system.information_schema.columns")['op_error'] = ["TIMEDOUT_STATE", ""]; q(e,"FROM system.information_schema.columns")['mode'] = "poll"
add("err_poll_timedout", e, dsn(PAT_S))
json.dump(cases, open('cases.json','w'), indent=1)
print(len(cases))
e = copy.deepcopy(nested); e['host_metadata'] = {"status": 200, "body": {"oidc_endpoint": "https://dbc-mock.cloud.databricks.com/oidc", "account_id": "acc-1", "workspace_id": "4321", "cloud": "azure", "host_type": "workspace", "token_federation_default_oidc_audiences": ["aud"]}}
add("nested_host_metadata_full", e, dsn("catalog=workspace&schema=nesting_examples&token=dapi123"))
e = copy.deepcopy(nm); e['host_metadata'] = {"status": 200, "body": {"oidc_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/alt", "workspace_id": "55"}}
add("nested_m2m_host_metadata", e, dsn("catalog=workspace&schema=nesting_examples&client_id=cid&client_secret=csec"))
e = copy.deepcopy(nested); e['host_metadata'] = {"status": 200, "body": {"workspace_id": 5}}
add("host_metadata_bad_type", e, dsn("catalog=workspace&schema=nesting_examples&token=dapi123"))
json.dump(cases, open('cases.json','w'), indent=1)
print(len(cases))
