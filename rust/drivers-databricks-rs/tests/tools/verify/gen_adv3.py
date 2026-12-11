import json, os, copy
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen_adv.py")).read().split("# --- env parsing ---")[0])
MSA = {"DATABRICKS_AUTH_TYPE": "metadata-service"}
case("ms_404_empty", nested, PAT, dict(MSA, DATABRICKS_METADATA_SERVICE_URL="http://@MOCK@/nothing"))
case("ms_404_text", nested, PAT, dict(MSA, DATABRICKS_METADATA_SERVICE_URL="http://@MOCK@/metadata-service"), metadata_service={"status": 404, "content_type": "text/plain", "body": "not here"})
case("ms_500_empty", nested, PAT, dict(MSA, DATABRICKS_METADATA_SERVICE_URL="http://@MOCK@/metadata-service"), metadata_service={"status": 500, "content_type": "text/plain", "body": ""})
case("ms_400_json", nested, PAT, dict(MSA, DATABRICKS_METADATA_SERVICE_URL="http://@MOCK@/metadata-service"), metadata_service={"status": 400, "body": {"error_code": "BAD", "message": "m"}})
case("ms_200_empty", nested, PAT, dict(MSA, DATABRICKS_METADATA_SERVICE_URL="http://@MOCK@/metadata-service"), metadata_service={"status": 200, "body": ""})
case("gh_404_empty", nested, PAT, {"ACTIONS_ID_TOKEN_REQUEST_URL": "http://@MOCK@/nothing", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t", "DATABRICKS_AUTH_TYPE": "github-oidc"}, oauth_server=OAUTH, token_sdk=SDKTOK)
case("aad_404_empty", nested, AZ_PAT, {"ARM_CLIENT_ID": "a", "ARM_CLIENT_SECRET": "b", "ARM_TENANT_ID": "t", "DATABRICKS_AUTH_TYPE": "azure-client-secret"}, aad_token={"status": 404, "content_type": "text/plain", "body": ""})
case("t_404_empty", nested, PAT, {}, seq={"/api/2.1/unity-catalog/tables/workspace.nesting_examples.orders": [{"status": 404, "content_type": "text/plain", "body": ""}]})
case("t_404_empty_json", nested, PAT, {}, seq={"/api/2.1/unity-catalog/tables/workspace.nesting_examples.orders": [{"status": 404, "body": ""}]})
json.dump(cases, open(os.path.join(HERE, "adv3_cases.json"), "w"), indent=1)
print(len(cases))
