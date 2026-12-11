#!/usr/bin/env python3
import json, os, copy
FIX = "/home/user/tbls/rust/drivers-databricks-rs/tests/fixtures"
HERE = os.path.dirname(os.path.abspath(__file__))
F = os.path.join(HERE, "files")
HOME = os.path.join(HERE, "home")
nested = json.load(open(f"{FIX}/nested/scenario.json"))
basic = json.load(open(f"{FIX}/basic/scenario.json"))
PAT = "databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&token=dapi123"
M2M = "databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=nesting_examples&client_id=cid&client_secret=csec"
PATB = PAT.replace("nesting_examples", "tpch")
AZ_PAT = PAT.replace("dbc-mock.cloud.databricks.com:443", "adb-12.azuredatabricks.net")
GCP_PAT = PAT.replace("dbc-mock.cloud.databricks.com:443", "1234.5.gcp.databricks.com")
OAUTH = {"status": 200, "body": {"authorization_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/authorize", "token_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/token"}}
OPENID = {"status": 200, "body": {"issuer": "https://dbc-mock.cloud.databricks.com/oidc", "token_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/token", "authorization_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/authorize"}}
TOK = {"status": 200, "body": {"access_token": "m2m-token", "token_type": "Bearer", "expires_in": 3600, "scope": "all-apis"}}
SDKTOK = {"status": 200, "body": {"access_token": "sdk-token", "token_type": "Bearer", "expires_in": 3600}}
m2m_base = dict(oauth_server=OAUTH, openid=OPENID, token=TOK, token_sdk=SDKTOK)
cases = []
def case(name, base, dsn, env=None, home=HOME, **extra):
    s = copy.deepcopy(base); s.update(extra)
    p = os.path.join(HERE, "scen", name + ".json"); json.dump(s, open(p, "w"), indent=1)
    e = {"HOME": home}; e.update(env or {})
    cases.append({"name": "adv_" + name, "scenario": p, "dsn": dsn, "env": e})
def prof(f, p="p1"):
    return {"DATABRICKS_CONFIG_PROFILE": p, "DATABRICKS_CONFIG_FILE": f"{F}/{f}"}
# --- env parsing ---
for v in ["1", "TRUE", "t", " true", "yes", ""]:
    case("bool_msi_" + (v.strip() or "empty").replace(" ", "sp") + ("_sp" if v.startswith(" ") else ""), nested, PAT, {"ARM_USE_MSI": v})
for v in ["0", "-1", "+5", "0x10", " 3", "1e3"]:
    case("int_rate_" + v.replace("+", "plus").replace("-", "neg").replace(" ", "sp"), nested, PAT, {"DATABRICKS_RATE_LIMIT": v})
case("http_timeout_bad", nested, PAT, {"DATABRICKS_HTTP_TIMEOUT_SECONDS": "abc"})
case("retry_timeout_env", nested, PAT, {"DATABRICKS_RETRY_TIMEOUT_SECONDS": "x"})
case("auth_type_upper", nested, PAT, {"DATABRICKS_AUTH_TYPE": "PAT"})
case("auth_type_space", nested, PAT, {"DATABRICKS_AUTH_TYPE": " pat"})
case("auth_type_empty", nested, PAT, {"DATABRICKS_AUTH_TYPE": ""})
case("client_secret_only_env", nested, PAT, {"DATABRICKS_CLIENT_SECRET": "s"})
case("client_id_env_pat", nested, PAT, {"DATABRICKS_CLIENT_ID": "x", "DATABRICKS_CLIENT_SECRET": "y"}, **m2m_base)
case("azure_resource_id", nested, PAT, {"DATABRICKS_AZURE_RESOURCE_ID": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Databricks/workspaces/w"})
case("arm_env_gov", nested, AZ_PAT, {"ARM_ENVIRONMENT": "usgovernment", "DATABRICKS_AUTH_TYPE": "nope"})
case("arm_env_bad", nested, AZ_PAT, {"ARM_ENVIRONMENT": "mars"})
case("account_id_env", nested, PAT, {"DATABRICKS_ACCOUNT_ID": "acc-9", "DATABRICKS_AUTH_TYPE": "nope"})
case("google_sa_env", nested, GCP_PAT, {"DATABRICKS_GOOGLE_SERVICE_ACCOUNT": "sa@x.iam.gserviceaccount.com"})
case("gcp_pat", nested, GCP_PAT, {})
case("debug_headers_env", nested, PAT, {"DATABRICKS_DEBUG_HEADERS": "true", "DATABRICKS_AUTH_TYPE": "nope"})
case("many_attrs_nope", nested, PAT, {"DATABRICKS_AUTH_TYPE": "nope", "DATABRICKS_CLUSTER_ID": "c", "DATABRICKS_WAREHOUSE_ID": "w", "DATABRICKS_USERNAME": "u", "DATABRICKS_PASSWORD": "pw", "ARM_TENANT_ID": "t", "DATABRICKS_SERVERLESS_COMPUTE_ID": "auto"})
case("basic_partial_user", nested, PAT, {"DATABRICKS_USERNAME": "u"})
case("basic_auth_type_pw_only", nested, PAT, {"DATABRICKS_AUTH_TYPE": "basic", "DATABRICKS_PASSWORD": "pw"})
# --- profiles ---
for f in ["quoted", "dup", "upper", "spaced", "bom", "empty", "unknown", "authbasic", "negretry", "noscheme", "emptykey", "crlf", "interp", "cont", "token", "skipverify", "azres", "hexint", "badtrunc", "twosections", "toplevel"]:
    case("prof_" + f, nested, PAT, prof(f + ".cfg"))
    case("prof_" + f + "_nope", nested, PAT, dict(prof(f + ".cfg"), DATABRICKS_AUTH_TYPE="nope"))
case("prof_settings_default", nested, PAT, {"DATABRICKS_CONFIG_FILE": f"{F}/settings_p2.cfg", "DATABRICKS_AUTH_TYPE": "nope"})
case("prof_tilde_file", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "DEFAULT", "DATABRICKS_CONFIG_FILE": "~/.databrickscfg", "DATABRICKS_AUTH_TYPE": "nope"}, home=os.path.join(HERE, "home2"))
case("home_default_profile", nested, PAT, {"DATABRICKS_AUTH_TYPE": "nope"}, home=os.path.join(HERE, "home2"))
case("home_default_basic", nested, PAT, {}, home=os.path.join(HERE, "home3"))
case("home_default_basic_pat", nested, PAT, {"DATABRICKS_AUTH_TYPE": "pat"}, home=os.path.join(HERE, "home3"))
case("prof_empty_name", nested, PAT, {"DATABRICKS_CONFIG_PROFILE": "", "DATABRICKS_CONFIG_FILE": f"{F}/quoted.cfg", "DATABRICKS_AUTH_TYPE": "nope"})
case("prof_file_empty_var", nested, PAT, {"DATABRICKS_CONFIG_FILE": "", "DATABRICKS_AUTH_TYPE": "nope"}, home=os.path.join(HERE, "home2"))
# --- credentials ---
MS = {"DATABRICKS_AUTH_TYPE": "metadata-service", "DATABRICKS_METADATA_SERVICE_URL": "http://@MOCK@/metadata-service"}
case("ms_expired", nested, PAT, MS, metadata_service={"status": 200, "body": {"access_token": "ms", "token_type": "Bearer", "expires_on": 1000}})
case("ms_badjson", nested, PAT, MS, metadata_service={"status": 200, "body": "{not json"})
case("ms_html", nested, PAT, MS, metadata_service={"status": 200, "content_type": "text/html", "body": "<html>x</html>"})
case("ms_chain", nested, PAT.replace("&token=dapi123", ""), {"DATABRICKS_METADATA_SERVICE_URL": "http://@MOCK@/metadata-service"}, metadata_service={"status": 200, "body": {"access_token": "ms", "token_type": "Bearer", "expires_on": 4102444800}})
GH = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://actions.example.com/idtoken?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "ghreq", "DATABRICKS_AUTH_TYPE": "github-oidc"}
case("gh_no_value", nested, PAT, GH, oauth_server=OAUTH, token_sdk=SDKTOK, github_idtoken={"status": 200, "body": {"count": 0}})
case("gh_html500", nested, PAT, GH, oauth_server=OAUTH, token_sdk=SDKTOK, github_idtoken={"status": 500, "content_type": "text/html", "body": "<html><pre>boom</pre></html>"})
case("gh_exchange_400", nested, PAT, GH, oauth_server=OAUTH, github_idtoken={"status": 200, "body": {"value": "j"}}, token_sdk={"status": 400, "body": {"error": "invalid_grant", "error_description": "bad federation policy"}})
case("gh_url_noquery", nested, PAT, dict(GH, ACTIONS_ID_TOKEN_REQUEST_URL="https://actions.example.com/idtoken"), oauth_server=OAUTH, token_sdk=SDKTOK, github_idtoken={"status": 200, "body": {"value": "j"}})
case("gh_client_id", nested, PAT, dict(GH, DATABRICKS_CLIENT_ID="fed-cid"), oauth_server=OAUTH, token_sdk=SDKTOK, github_idtoken={"status": 200, "body": {"value": "j"}})
case("env_oidc_empty", nested, PAT, {"DATABRICKS_AUTH_TYPE": "env-oidc", "DATABRICKS_OIDC_TOKEN": ""}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("file_oidc_ws", nested, PAT, {"DATABRICKS_AUTH_TYPE": "file-oidc", "DATABRICKS_OIDC_TOKEN_FILEPATH": f"{F}/ws.jwt"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("file_oidc_dir", nested, PAT, {"DATABRICKS_AUTH_TYPE": "file-oidc", "DATABRICKS_OIDC_TOKEN_FILEPATH": F}, oauth_server=OAUTH, token_sdk=SDKTOK)
AZ = {"ARM_CLIENT_ID": "az-cid", "ARM_CLIENT_SECRET": "az-sec", "ARM_TENANT_ID": "tenant-1", "DATABRICKS_AUTH_TYPE": "azure-client-secret"}
case("az_secret_badjson", nested, AZ_PAT, AZ, aad_token={"status": 200, "body": "nope"})
case("az_secret_no_tenant", nested, AZ_PAT, {"ARM_CLIENT_ID": "a", "ARM_CLIENT_SECRET": "b", "DATABRICKS_AUTH_TYPE": "azure-client-secret"}, aad_auth={"status": 302, "content_type": "text/html\r\nLocation: https://login.microsoftonline.com/tenant-7/oauth2/authorize", "body": ""}, aad_token={"status": 200, "body": {"access_token": "aad", "token_type": "Bearer", "expires_in": 3600}})
case("az_secret_chain", nested, AZ_PAT.replace("&token=dapi123", ""), {"ARM_CLIENT_ID": "az-cid", "ARM_CLIENT_SECRET": "az-sec", "ARM_TENANT_ID": "tenant-1"}, aad_token={"status": 200, "body": {"access_token": "aad", "token_type": "Bearer", "expires_in": 3600}})
case("az_secret_403_json", nested, AZ_PAT, AZ, aad_token={"status": 403, "body": {"error": "unauthorized_client"}})
case("msi_no_token", nested, AZ_PAT, {"ARM_USE_MSI": "true", "DATABRICKS_AUTH_TYPE": "azure-msi"}, msi_token={"status": 200, "body": {"token_type": "Bearer"}})
case("msi_not_azure", nested, PAT, {"ARM_USE_MSI": "true", "DATABRICKS_AUTH_TYPE": "azure-msi"})
case("no_creds_at_all", nested, PAT.replace("&token=dapi123", ""), {})
case("no_creds_azure", nested, AZ_PAT.replace("&token=dapi123", ""), {}, aad_auth={"status": 200, "body": ""})
case("m2m_token_no_access", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, oauth_server=OAUTH, openid=OPENID, token=TOK, token_sdk={"status": 200, "body": {"token_type": "Bearer"}})
case("m2m_token_expired", nested, M2M, {"DATABRICKS_AUTH_TYPE": "oauth-m2m"}, oauth_server=OAUTH, openid=OPENID, token=TOK, token_sdk={"status": 200, "body": {"access_token": "x", "token_type": "Bearer", "expires_in": -5}})
# --- Tables.Get errors ---
T = "/api/2.1/unity-catalog/tables/workspace.nesting_examples.orders"
case("t_401", nested, PAT, {}, seq={T: [{"status": 401, "body": {"error_code": "UNAUTHENTICATED", "message": "bad token"}}]})
case("t_403_details", nested, PAT, {}, seq={T: [{"status": 403, "body": {"error_code": "PERMISSION_DENIED", "message": "no", "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "R", "domain": "d"}]}}]})
case("t_200_badjson", nested, PAT, {}, seq={T: [{"status": 200, "body": "{bad"}]})
case("t_404_html_nopre", nested, PAT, {}, seq={T: [{"status": 404, "content_type": "text/html", "body": "<html>nf</html>"}]})
case("t_500_error_field", nested, PAT, {}, seq={T: [{"status": 500, "body": {"error": "something broke"}}]})
case("t_400_empty", nested, PAT, {}, seq={T: [{"status": 400, "content_type": "text/plain", "body": ""}]})
case("t_429_retry_after", nested, PAT, {}, seq={T: [{"status": 429, "content_type": "application/json\r\nRetry-After: 1", "body": {"error_code": "X", "message": "y"}}]})
case("t_502_text_then_ok", nested, PAT, {}, seq={T: [{"status": 502, "content_type": "text/plain", "body": "Bad Gateway"}]})
case("t_409_string_colon", nested, PAT, {}, seq={T: [{"status": 409, "content_type": "text/plain", "body": "RESOURCE_CONFLICT: a: b"}]})
case("t_500_json_array", nested, PAT, {}, seq={T: [{"status": 500, "body": [1, 2]}]})
case("t_200_wrong_type", nested, PAT, {}, seq={T: [{"status": 200, "body": {"columns": "x"}}]})
case("t_401_unicode_msg", nested, PAT, {}, seq={T: [{"status": 401, "body": {"error_code": "UNAUTHENTICATED", "message": "über   \"q\" <b>"}}]})
json.dump(cases, open(os.path.join(HERE, "adv_cases.json"), "w"), indent=1)
print(len(cases))
