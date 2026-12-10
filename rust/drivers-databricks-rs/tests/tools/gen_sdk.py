#!/usr/bin/env python3
"""Generate SDK config/auth/retry scenarios for drivers-databricks-rs (Go vs Rust)."""
import json, os, copy
FIX = "/home/user/tbls/rust/drivers-databricks-rs/tests/fixtures"
HERE = os.path.dirname(os.path.abspath(__file__))
F = os.path.join(HERE, "files")
HOME = os.path.join(HERE, "home")
os.makedirs(os.path.join(HERE, "scen"), exist_ok=True)
nested = json.load(open(f"{FIX}/nested/scenario.json"))
basic = json.load(open(f"{FIX}/basic/scenario.json"))
PAT = "databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&token=dapi123"
M2M = "databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&client_id=cid&client_secret=csec"
AZ_PAT = PAT.replace("dbc-mock.cloud.databricks.com:443", "adb-12.azuredatabricks.net")
AZ_PAT_PORT = PAT.replace("dbc-mock.cloud.databricks.com", "adb-12.azuredatabricks.net")
AZ_M2M = M2M.replace("dbc-mock.cloud.databricks.com:443", "adb-12.azuredatabricks.net")
OAUTH = {"status": 200, "body": {"authorization_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/authorize", "token_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/token"}}
OPENID = {"status": 200, "body": {"issuer": "https://dbc-mock.cloud.databricks.com/oidc", "token_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/token", "authorization_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/authorize"}}
TOK = {"status": 200, "body": {"access_token": "m2m-token", "token_type": "Bearer", "expires_in": 3600, "scope": "all-apis"}}
SDKTOK = {"status": 200, "body": {"access_token": "sdk-token", "token_type": "Bearer", "expires_in": 3600}}
cases = []
def case(name, base, dsn, env=None, **extra):
    s = copy.deepcopy(base)
    s.update(extra)
    p = os.path.join(HERE, "scen", name + ".json")
    json.dump(s, open(p, "w"), indent=1)
    e = {"HOME": HOME}
    e.update(env or {})
    cases.append({"name": name, "scenario": p, "dsn": dsn, "env": e})
m2m_base = dict(oauth_server=OAUTH, openid=OPENID, token=TOK, token_sdk=SDKTOK)
# --- configuration from the environment ---
case("env_conflict_basic", nested, PAT, {"DATABRICKS_USERNAME": "u", "DATABRICKS_PASSWORD": "p"})
case("env_conflict_azure", nested, M2M, {"ARM_CLIENT_SECRET": "x", "ARM_TENANT_ID": "t"}, **m2m_base)
case("env_conflict_google", nested, PAT, {"GOOGLE_CREDENTIALS": "{}", "DATABRICKS_HOST": "https://x.example.com"})
case("env_auth_type_resolves_conflict", nested, PAT, {"DATABRICKS_USERNAME": "u", "DATABRICKS_AUTH_TYPE": "pat"})
case("env_bad_bool", nested, PAT, {"ARM_USE_MSI": "maybe"})
case("env_bad_int", nested, PAT, {"DATABRICKS_RATE_LIMIT": "x"})
case("env_big_int", nested, PAT, {"DATABRICKS_DEBUG_TRUNCATE_BYTES": "99999999999999999999"})
case("env_auth_type_unknown", nested, PAT, {"DATABRICKS_AUTH_TYPE": "nope"})
case("env_auth_type_unknown_flat", basic, PAT.replace("nesting_examples", "tpch"), {"DATABRICKS_AUTH_TYPE": "nope"})
case("env_workspace_id", nested, PAT, {"DATABRICKS_WORKSPACE_ID": "4242", "DATABRICKS_CLUSTER_ID": "c1"})
case("env_token_ignored", nested, PAT, {"DATABRICKS_TOKEN": "other", "DATABRICKS_HOST": "https://other.example.com"})
case("env_group_pat", nested, PAT, {"DATABRICKS_GROUP_ID": "g1"})
case("env_group_pat_auth_type", nested, PAT, {"DATABRICKS_GROUP_ID": "g1", "DATABRICKS_AUTH_TYPE": "pat"})
case("env_scopes_m2m", nested, M2M, {"DATABRICKS_GROUP_ID": "g9"}, **m2m_base)
case("env_cicd_agent", nested, PAT, {"GITHUB_ACTIONS": "true", "CLAUDECODE": "1", "DATABRICKS_RUNTIME_VERSION": "15.4"})
# --- profiles ---
case("profile_p1", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg"})
case("profile_missing", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "nope", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg"})
case("profile_basic_conflict", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "pbasic", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg"})
case("profile_bad_int", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "pbad", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg"})
case("profile_settings_reserved", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "__settings__", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg"})
case("profile_unclosed", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": f"{F}/unclosed.cfg"})
case("profile_nodelim", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": f"{F}/nodelim.cfg"})
case("profile_no_file", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": f"{F}/does-not-exist.cfg"})
case("profile_dir", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": F})
case("profile_home_default", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "p1"})
case("profile_basic_auth_type", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "pbasic", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg", "DATABRICKS_AUTH_TYPE": "basic"})
# --- credential strategies ---
case("auth_basic", nested, PAT, {"DATABRICKS_AUTH_TYPE": "basic", "DATABRICKS_USERNAME": "u", "DATABRICKS_PASSWORD": "p:w"})
case("auth_basic_missing", nested, PAT, {"DATABRICKS_AUTH_TYPE": "basic"})
case("auth_m2m_auth_type_pat_missing", nested, M2M, {"DATABRICKS_AUTH_TYPE": "pat"}, **m2m_base)
case("auth_databricks_cli", nested, PAT, {"DATABRICKS_AUTH_TYPE": "databricks-cli"})
case("auth_databricks_cli_path", nested, PAT, {"DATABRICKS_AUTH_TYPE": "databricks-cli", "DATABRICKS_CLI_PATH": "/nonexistent/databricks"})
GH = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://actions.example.com/idtoken?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "ghreq"}
GHTOK = {"status": 200, "body": {"count": 1, "value": "gh-id-token"}}
case("auth_github_oidc", nested, PAT, dict(GH, DATABRICKS_AUTH_TYPE="github-oidc"), oauth_server=OAUTH, token_sdk=SDKTOK, github_idtoken=GHTOK)
case("auth_github_oidc_missing", nested, PAT, {"DATABRICKS_AUTH_TYPE": "github-oidc"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("auth_github_oidc_401", nested, PAT, dict(GH, DATABRICKS_AUTH_TYPE="github-oidc"), oauth_server=OAUTH, token_sdk=SDKTOK, github_idtoken={"status": 401, "body": "bad gh token"})
case("auth_github_oidc_audience", nested, PAT, dict(GH, DATABRICKS_AUTH_TYPE="github-oidc", DATABRICKS_TOKEN_AUDIENCE="aud-1"), oauth_server=OAUTH, token_sdk=SDKTOK, github_idtoken=GHTOK)
case("auth_m2m_fallback_github_oidc", nested, M2M, GH, oauth_server=OAUTH, openid=OPENID, token=TOK, github_idtoken=GHTOK,
     seq={"/oidc/v1/token": [{"status": 401, "body": {"error": "invalid_client"}}, {"status": 200, "body": {"access_token": "wif-token", "token_type": "Bearer", "expires_in": 3600}}]})
case("auth_env_oidc", nested, PAT, {"DATABRICKS_AUTH_TYPE": "env-oidc", "DATABRICKS_OIDC_TOKEN": "env-jwt"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("auth_env_oidc_custom", nested, PAT, {"DATABRICKS_AUTH_TYPE": "env-oidc", "DATABRICKS_OIDC_TOKEN_ENV": "MY_JWT"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("auth_file_oidc", nested, PAT, {"DATABRICKS_AUTH_TYPE": "file-oidc", "DATABRICKS_OIDC_TOKEN_FILEPATH": f"{F}/oidc.jwt"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("auth_file_oidc_missing", nested, PAT, {"DATABRICKS_AUTH_TYPE": "file-oidc", "DATABRICKS_OIDC_TOKEN_FILEPATH": f"{F}/nope.jwt"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("auth_file_oidc_empty", nested, PAT, {"DATABRICKS_AUTH_TYPE": "file-oidc", "DATABRICKS_OIDC_TOKEN_FILEPATH": f"{F}/empty.jwt"}, oauth_server=OAUTH, token_sdk=SDKTOK)
ADO = {"SYSTEM_ACCESSTOKEN": "ado-tok", "SYSTEM_TEAMFOUNDATIONCOLLECTIONURI": "https://devops.example.com/org", "SYSTEM_PLANID": "plan", "SYSTEM_JOBID": "job", "SYSTEM_TEAMPROJECTID": "proj", "SYSTEM_HOSTTYPE": "build"}
case("auth_azure_devops_oidc", nested, PAT, dict(ADO, DATABRICKS_AUTH_TYPE="azure-devops-oidc"), oauth_server=OAUTH, token_sdk=SDKTOK, ado_idtoken={"status": 200, "body": {"oidcToken": "ado-jwt"}})
case("auth_azure_devops_oidc_missing", nested, PAT, {"DATABRICKS_AUTH_TYPE": "azure-devops-oidc", "SYSTEM_ACCESSTOKEN": "t"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("auth_azure_devops_oidc_empty", nested, PAT, dict(ADO, DATABRICKS_AUTH_TYPE="azure-devops-oidc"), oauth_server=OAUTH, token_sdk=SDKTOK, ado_idtoken={"status": 200, "body": {"oidcToken": ""}})
MS = {"DATABRICKS_AUTH_TYPE": "metadata-service", "DATABRICKS_METADATA_SERVICE_URL": "http://@MOCK@/metadata-service"}
case("auth_metadata_service", nested, PAT, MS, metadata_service={"status": 200, "body": {"access_token": "ms-token", "token_type": "Bearer", "expires_on": 4102444800}})
case("auth_metadata_service_string_expiry", nested, PAT, MS, metadata_service={"status": 200, "body": {"access_token": "ms-token", "token_type": "bearer", "expires_on": "4102444800"}})
case("auth_metadata_service_no_token", nested, PAT, MS, metadata_service={"status": 200, "body": {"token_type": "Bearer", "expires_on": 1}})
case("auth_metadata_service_bad_expiry", nested, PAT, MS, metadata_service={"status": 200, "body": {"access_token": "a", "expires_on": 1.5}})
case("auth_metadata_service_403", nested, PAT, MS, metadata_service={"status": 403, "body": "forbidden here"})
case("auth_metadata_service_not_local", nested, PAT, {"DATABRICKS_AUTH_TYPE": "metadata-service", "DATABRICKS_METADATA_SERVICE_URL": "http://example.com/x"})
AZ = {"ARM_CLIENT_ID": "az-cid", "ARM_CLIENT_SECRET": "az-sec", "ARM_TENANT_ID": "tenant-1"}
AADTOK = {"status": 200, "body": {"access_token": "aad-token", "token_type": "Bearer", "expires_in": 3600}}
case("auth_azure_client_secret", nested, AZ_PAT, dict(AZ, DATABRICKS_AUTH_TYPE="azure-client-secret"), aad_token=AADTOK)
case("auth_azure_client_secret_401", nested, AZ_PAT, dict(AZ, DATABRICKS_AUTH_TYPE="azure-client-secret"), aad_token={"status": 401, "body": {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided. Trace ID: abc", "error_uri": "https://login.microsoftonline.com/error?code=7000215"}})
case("auth_azure_client_secret_400_text", nested, AZ_PAT, dict(AZ, DATABRICKS_AUTH_TYPE="azure-client-secret"), aad_token={"status": 400, "content_type": "text/plain", "body": "plain failure"})
case("auth_azure_client_secret_not_azure", nested, PAT, dict(AZ, DATABRICKS_AUTH_TYPE="azure-client-secret"))
MSI = {"ARM_USE_MSI": "true", "DATABRICKS_AUTH_TYPE": "azure-msi"}
case("auth_azure_msi", nested, AZ_PAT, MSI, msi_token={"status": 200, "body": {"access_token": "msi-token", "token_type": "Bearer", "expires_on": "4102444800", "resource": "x"}})
case("auth_azure_msi_client_id", nested, AZ_PAT, dict(MSI, ARM_CLIENT_ID="mi-1"), msi_token={"status": 200, "body": {"access_token": "msi-token", "token_type": "Bearer", "expires_on": "4102444800"}})
case("auth_azure_msi_400", nested, AZ_PAT, MSI, msi_token={"status": 400, "body": {"error": "invalid_request", "error_description": "Identity not found"}})
case("auth_azure_msi_port_cloud", nested, AZ_PAT_PORT, MSI, msi_token={"status": 200, "body": {"access_token": "msi-token", "token_type": "Bearer", "expires_on": "4102444800"}}, host_metadata={"status": 200, "body": {"cloud": "azure", "oidc_endpoint": "https://adb-12.azuredatabricks.net/oidc"}})
case("auth_azure_secret_port_cloud", nested, AZ_PAT_PORT, dict(AZ, DATABRICKS_AUTH_TYPE="azure-client-secret"), aad_token=AADTOK, host_metadata={"status": 200, "body": {"cloud": "Azure"}})
case("auth_m2m_azure_chain_cli", nested, AZ_M2M, {}, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [{"status": 401, "body": "no"}]}, aad_auth={"status": 302, "content_type": "text/html\r\nLocation: /tenant-5/oauth2/authorize", "body": ""})
case("auth_github_oidc_azure", nested, AZ_PAT, dict(GH, ARM_CLIENT_ID="az-cid", ARM_TENANT_ID="tenant-1", DATABRICKS_AUTH_TYPE="github-oidc-azure"), github_idtoken=GHTOK, aad_token={"status": 200, "body": {"access_token": "aad-oidc", "token_type": "Bearer", "expires_on": "4102444800"}})
case("auth_azure_cli_not_found", nested, AZ_PAT, {"DATABRICKS_AUTH_TYPE": "azure-cli"}, aad_auth={"status": 302, "content_type": "text/html\r\nLocation: https://login.microsoftonline.com/tenant-9/oauth2/authorize?client_id=x", "body": ""})
case("auth_azure_cli_no_location", nested, AZ_PAT, {"DATABRICKS_AUTH_TYPE": "azure-cli"}, aad_auth={"status": 200, "body": ""})
case("auth_google_credentials_not_gcp", nested, PAT, {"DATABRICKS_AUTH_TYPE": "google-credentials", "GOOGLE_CREDENTIALS": "{}"})
# --- M2M on account / unified hosts ---
case("m2m_account_host", nested, M2M, {}, openid=OPENID, token=TOK, host_metadata={"status": 200, "body": {"host_type": "account", "account_id": "acc-1"}}, account_token=SDKTOK)
case("m2m_unified_host", nested, M2M, {}, openid=OPENID, token=TOK, token_sdk=SDKTOK, host_metadata={"status": 200, "body": {"host_type": "unified", "account_id": "acc-1"}})
case("m2m_unified_host_auth_type", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, openid=OPENID, token=TOK, token_sdk=SDKTOK, host_metadata={"status": 200, "body": {"host_type": "unified", "account_id": "acc-1"}})
case("m2m_unified_discovery", nested, M2M, {}, openid=OPENID, token=TOK, token_sdk=SDKTOK, oauth_server=OAUTH, host_metadata={"status": 200, "body": {"host_type": "unified", "account_id": "acc-1", "workspace_id": "77", "oidc_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/accounts/{account_id}", "cloud": "aws"}})
case("m2m_discovery_404_auth_type", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, openid=OPENID, token=TOK, token_sdk=SDKTOK)
case("m2m_token_401_auth_type", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, oauth_server=OAUTH, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [{"status": 401, "body": {"error": "invalid_client"}}]})
case("m2m_token_429_auth_type", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, oauth_server=OAUTH, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [{"status": 429, "body": "rate limit hit"}]})
case("m2m_token_502_then_ok", nested, M2M, {}, oauth_server=OAUTH, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [{"status": 502, "body": "bad gateway"}]})
case("m2m_token_503_chain", nested, M2M, {}, oauth_server=OAUTH, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [{"status": 503, "body": "busy"}]})
case("m2m_discovery_html", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, openid=OPENID, token=TOK, oauth_server={"status": 200, "content_type": "text/html", "body": "<html>login</html>"})
case("m2m_group", nested, M2M, {"DATABRICKS_GROUP_ID": "grp"}, **m2m_base)
case("m2m_scopes_profile", nested, M2M, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg"}, **m2m_base)
# --- host metadata ---
case("metadata_html", nested, PAT, {}, host_metadata={"status": 200, "content_type": "text/html", "body": "<!doctype html><html></html>"})
case("metadata_audiences", nested, M2M, dict(GH), openid=OPENID, token=TOK, github_idtoken=GHTOK, oauth_server=OAUTH,
     host_metadata={"status": 200, "body": {"oidc_endpoint": "https://dbc-mock.cloud.databricks.com/oidc", "token_federation_default_oidc_audiences": ["aud-x", "aud-y"], "cloud": "AZURE"}},
     seq={"/oidc/v1/token": [{"status": 400, "body": {"error": "invalid_client"}}, {"status": 200, "body": {"access_token": "wif", "token_type": "Bearer", "expires_in": 60}}]})
# --- Tables.Get: retries, errors, names ---
T = "/api/2.1/unity-catalog/tables/workspace.nesting_examples.orders"
tbl = nested["tables"]["workspace.nesting_examples.orders"]
case("tables_503_then_ok", nested, PAT, {}, seq={T: [{"status": 503, "body": {"error_code": "TEMPORARILY_UNAVAILABLE", "message": "try later"}}, {"status": 503, "body": ""}]})
case("tables_429_text", nested, PAT, {}, seq={T: [{"status": 429, "content_type": "text/plain", "body": "slow down"}]})
case("tables_429_json", nested, PAT, {}, seq={T: [{"status": 429, "body": {"error_code": "REQUEST_LIMIT_EXCEEDED", "message": "limit"}}]})
case("tables_400_limit_code", nested, PAT, {}, seq={T: [{"status": 400, "body": {"error_code": "REQUEST_LIMIT_EXCEEDED", "message": "x"}}]})
case("tables_500_worker_env", nested, PAT, {}, seq={T: [{"status": 500, "body": {"message": "worker env abc not found"}}, {"status": 500, "body": {"message": "Timed out after 30s"}}]})
case("tables_html_pre", nested, PAT, {}, seq={T: [{"status": 500, "content_type": "text/html", "body": "<html><body><pre>Internal error happened.</pre></body></html>"}]})
case("tables_html_pre_multi", nested, PAT, {}, seq={T: [{"status": 403, "content_type": "text/html", "body": "<html>\n<pre> a </pre><pre>b.</pre>\n</html>"}]})
case("tables_html_200", nested, PAT, {}, seq={T: [{"status": 200, "content_type": "text/html", "body": "<html>sign in</html>"}]})
case("tables_string_error", nested, PAT, {}, seq={T: [{"status": 404, "content_type": "text/plain", "body": "NOT_FOUND: no table"}]})
case("tables_scim", nested, PAT, {}, seq={T: [{"status": 404, "body": {"detail": "null", "scimType": "x", "status": "404"}}]})
def renamed(newname, key):
    s = copy.deepcopy(nested)
    for q in s["queries"]:
        for r in q.get("rows", []):
            for i, v in enumerate(r):
                if v == "orders": r[i] = newname
    s["tables"] = {key: tbl}
    return s
case("name_space", renamed("my orders", "workspace.nesting_examples.my%20orders"), PAT)
case("name_percent_ok", renamed("a%41b", "workspace.nesting_examples.a%41b"), PAT)
case("name_percent_bad", renamed("a%zz", "x"), PAT)
case("name_query", renamed("a?b=c", "workspace.nesting_examples.a"), PAT)
case("name_unicode", renamed("注文", "workspace.nesting_examples.%E6%B3%A8%E6%96%87"), PAT)
case("name_ctl", renamed("a\x01b", "x"), PAT)
json.dump(cases, open(os.path.join(HERE, "cases.json"), "w"), indent=1)
print(len(cases))
SDK429 = {"status": 429, "body": "rate limit reached"}
case("m2m_token_429_sdk_visible", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, oauth_server=OAUTH, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [TOK, SDK429]})
case("m2m_token_502_sdk_retry", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, oauth_server=OAUTH, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [TOK, {"status": 502, "body": "bad gw"}, {"status": 502, "body": "bad gw"}]})
case("m2m_token_504_sdk", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, oauth_server=OAUTH, openid=OPENID, token=TOK, seq={"/oidc/v1/token": [TOK, {"status": 504, "body": "gateway timeout"}]})
case("tables_503_retry_timeout_profile", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "p1", "DATABRICKS_CONFIG_FILE": f"{F}/p1.cfg"}, seq={T: [{"status": 503, "body": {"error_code": "TEMPORARILY_UNAVAILABLE", "message": "busy"}}] * 40})
json.dump(cases, open(os.path.join(HERE, "cases.json"), "w"), indent=1)
print(len(cases))
case("tables_503_retry_5min", nested, PAT, {}, seq={T: [{"status": 503, "body": {"error_code": "TEMPORARILY_UNAVAILABLE", "message": "still busy"}}] * 60})
json.dump(cases, open(os.path.join(HERE, "cases.json"), "w"), indent=1)
print(len(cases))
BADSESS = "text/plain\r\nX-Thriftserver-Error-Message: Invalid SessionHandle: 01ef-abc"
PATB = PAT.replace("nesting_examples", "tpch")
direct_open = json.load(open(f"{FIX}/direct_open/scenario.json"))
dpaged = json.load(open(f"{FIX}/direct_paged/scenario.json"))
dcase = json.load(open(f"{FIX}/direct_paged/case.json"))
case("bad_session_once", basic, PATB, {}, http_failures={"ExecuteStatement": [400]}, failure_content_type=BADSESS)
case("bad_session_twice", basic, PATB, {}, http_failures={"ExecuteStatement": [400, 400]}, failure_content_type=BADSESS)
case("bad_session_thrice", basic, PATB, {}, http_failures={"ExecuteStatement": [400, 400, 400]}, failure_content_type=BADSESS)
case("bad_session_other_header", basic, PATB, {}, http_failures={"ExecuteStatement": [400]}, failure_content_type="text/plain\r\nX-Thriftserver-Error-Message: Something else")
case("bad_session_close_op", direct_open, PATB, {}, http_failures={"CloseOperation": [400]}, failure_content_type=BADSESS)
case("bad_session_fetch", dpaged, dcase["dsn"], {}, http_failures={"FetchResults": [400]}, failure_content_type=BADSESS)
case("bad_session_fetch_close", dpaged, dcase["dsn"], {}, http_failures={"FetchResults": [400], "CloseOperation": [400]}, failure_content_type=BADSESS)
json.dump(cases, open(os.path.join(HERE, "cases.json"), "w"), indent=1)
print(len(cases))
def compressed(base, mode):
    s = copy.deepcopy(base)
    for q in s["queries"]:
        if q.get("format", "arrow") in ("arrow", "cloud") and "raw_exec" not in q:
            q["compress"] = mode
    return s
cloud = json.load(open(f"{FIX}/cloudfetch/scenario.json")); ccase = json.load(open(f"{FIX}/cloudfetch/case.json"))
case("arrow_lz4", compressed(basic, "lz4"), PATB)
case("arrow_lz4_raw", compressed(basic, "lz4raw"), PATB)
case("arrow_lz4_nested", compressed(nested, "lz4"), PAT)
case("arrow_lz4_paged", compressed(dpaged, "lz4"), dcase["dsn"])
case("arrow_lz4_cloudfetch", compressed(cloud, "lz4"), ccase["dsn"])
json.dump(cases, open(os.path.join(HERE, "cases.json"), "w"), indent=1)
print(len(cases))
