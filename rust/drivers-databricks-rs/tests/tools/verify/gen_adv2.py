#!/usr/bin/env python3
import json, os, copy
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen_adv.py")).read().split("# --- env parsing ---")[0])
GCP1 = PAT.replace("dbc-mock.cloud.databricks.com", "1234567.gcp.databricks.com")
tbl = nested["tables"]["workspace.nesting_examples.orders"]
def renamed(newname, key):
    s = copy.deepcopy(nested)
    for q in s["queries"]:
        for r in q.get("rows", []):
            for i, v in enumerate(r):
                if v == "orders": r[i] = newname
    s["tables"] = {key: tbl}
    return s
import urllib.parse
for i, n in enumerate(["a/b", "a#b", "a+b", "a b%20", "..", "a;b", "a\\b", "%", "a&b=c", "a ", "\U0001F600", "a\tb", "日本 語", "a%2Fb", "a:b", "@x", "a[0]", "a'b\"c", "a\x7fb", "a~!$*()", "%%", "a%"]):
    key = "workspace.nesting_examples." + urllib.parse.quote(n, safe="")
    case(f"name2_{i:02d}", renamed(n, key), PAT)
case("gcp_pat", nested, GCP1, {})
case("gcp_google_creds_auth", nested, GCP1, {"DATABRICKS_AUTH_TYPE": "google-credentials", "GOOGLE_CREDENTIALS": "{}"})
case("gcp_google_id_auth", nested, GCP1, {"DATABRICKS_AUTH_TYPE": "google-id"})
case("gcp_nope", nested, GCP1, {"DATABRICKS_AUTH_TYPE": "nope", "DATABRICKS_GOOGLE_SERVICE_ACCOUNT": "sa@x"})
BADSESS = "text/plain\r\nX-Thriftserver-Error-Message: Invalid SessionHandle: 01ef-abc"
PATB = PAT.replace("nesting_examples", "tpch")
direct_open = json.load(open(f"{FIX}/direct_open/scenario.json"))
poll = json.load(open(f"{FIX}/poll_paged/scenario.json")); pcase = json.load(open(f"{FIX}/poll_paged/case.json"))
cols = json.load(open(f"{FIX}/columns_format/scenario.json")); ccase = json.load(open(f"{FIX}/columns_format/case.json"))
case("bs_get_status", poll, pcase["dsn"], {}, http_failures={"GetOperationStatus": [400]}, failure_content_type=BADSESS)
case("bs_metadata", direct_open, PATB, {}, http_failures={"GetResultSetMetadata": [400]}, failure_content_type=BADSESS)
case("bs_close_session", nested, PAT, {}, http_failures={"CloseSession": [400]}, failure_content_type=BADSESS)
case("bs_exec_500", basic, PATB, {}, http_failures={"ExecuteStatement": [500]}, failure_content_type=BADSESS)
case("bs_exec_4x", basic, PATB, {}, http_failures={"ExecuteStatement": [400, 400, 400, 400]}, failure_content_type=BADSESS)
case("bs_exec_lower", basic, PATB, {}, http_failures={"ExecuteStatement": [400]}, failure_content_type="text/plain\r\nX-Thriftserver-Error-Message: invalid sessionhandle")
case("bs_exec_nested_m2m", nested, M2M, {}, http_failures={"ExecuteStatement": [400]}, failure_content_type=BADSESS, **m2m_base)
case("bs_cols", cols, ccase["dsn"], {}, http_failures={"ExecuteStatement": [400]}, failure_content_type=BADSESS)
def compressed(base, mode):
    s = copy.deepcopy(base)
    for q in s["queries"]:
        if q.get("format", "arrow") in ("arrow", "cloud") and "raw_exec" not in q:
            q["compress"] = mode
    return s
case("lz4_poll", compressed(poll, "lz4"), pcase["dsn"])
case("lz4_badsess", compressed(basic, "lz4"), PATB, {}, http_failures={"ExecuteStatement": [400]}, failure_content_type=BADSESS)
T = "/api/2.1/unity-catalog/tables/workspace.nesting_examples.orders"
case("t_503_then_401", nested, PAT, {}, seq={T: [{"status": 503, "body": {"error_code": "TEMPORARILY_UNAVAILABLE", "message": "x"}}, {"status": 401, "body": {"error_code": "UNAUTHENTICATED", "message": "gone"}}]})
case("t_429_profile_m2m", nested, M2M, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": f"{F}/crlf.cfg"}, seq={T: [{"status": 429, "body": "slow"}]}, **m2m_base)
case("t_504_html", nested, PAT, {}, seq={T: [{"status": 504, "content_type": "text/html", "body": "<html><body><pre>gw</pre></body></html>"}]})
case("t_403_ip_acl", nested, PAT, {}, seq={T: [{"status": 403, "body": {"error_code": "403", "message": "Source IP address: 1.2.3.4 is blocked by Databricks IP ACL for workspace: 1"}}]})
case("t_400_invalid_param", nested, PAT, {}, seq={T: [{"status": 400, "body": {"error_code": "INVALID_PARAMETER_VALUE", "message": "bad", "details": [{"@type": "type.googleapis.com/google.rpc.BadRequest", "field_violations": [{"field": "a", "description": "b"}]}]}}]})
case("t_404_nested_err", nested, PAT, {}, seq={T: [{"status": 404, "body": {"error_code": "NOT_FOUND", "message": ""}}]})
case("t_500_empty_json", nested, PAT, {}, seq={T: [{"status": 500, "body": {}}]})
case("t_418", nested, PAT, {}, seq={T: [{"status": 418, "content_type": "text/plain", "body": "teapot"}]})
case("log_level_warn", nested, PAT, {"DATABRICKS_LOG_LEVEL": "warn"}, host_metadata={"status": 500, "body": "x"})
case("m2m_ms_chain_order", nested, M2M, {"DATABRICKS_METADATA_SERVICE_URL": "http://@MOCK@/metadata-service"}, metadata_service={"status": 200, "body": {"access_token": "ms", "token_type": "Bearer", "expires_on": 4102444800}}, **m2m_base)
case("pat_and_ms_url_env", nested, PAT, {"DATABRICKS_METADATA_SERVICE_URL": "http://@MOCK@/metadata-service"}, metadata_service={"status": 500, "body": "no"})
case("ms_401_then", nested, PAT, {"DATABRICKS_AUTH_TYPE": "metadata-service", "DATABRICKS_METADATA_SERVICE_URL": "http://@MOCK@/metadata-service"}, seq={"/metadata-service": [{"status": 401, "body": "unauth"}]})
case("ms_https_url", nested, PAT, {"DATABRICKS_AUTH_TYPE": "metadata-service", "DATABRICKS_METADATA_SERVICE_URL": "https://localhost/x"})
case("ms_bad_url", nested, PAT, {"DATABRICKS_AUTH_TYPE": "metadata-service", "DATABRICKS_METADATA_SERVICE_URL": "::not a url"})
json.dump(cases, open(os.path.join(HERE, "adv2_cases.json"), "w"), indent=1)
print(len(cases))
