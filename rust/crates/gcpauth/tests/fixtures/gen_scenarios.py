#!/usr/bin/env python3
"""Writes the differential scenarios (tests/fixtures/scenarios/*.json) and the batch
oracle inputs (tests/fixtures/batch/*.json). The Go oracle (see README) runs each of them
and its outputs are committed under tests/fixtures/expected/.

Placeholders: {{DIR}} scenario temp dir (HOME), {{HTTP}} plain-HTTP fake server
host:port, {{KEY}} the test RSA key (JSON-escaped PEM), {{API}} the fake API server.
"""
import base64
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SC = os.path.join(HERE, "scenarios")
BATCH = os.path.join(HERE, "batch")
os.makedirs(SC, exist_ok=True)
os.makedirs(BATCH, exist_ok=True)

EMAIL = "sa@p1.iam.gserviceaccount.com"
TARGET = "target@p1.iam.gserviceaccount.com"
JSONH = {"Content-Type": "application/json"}


def sa(token_uri="http://{{HTTP}}/token", **extra):
    d = {
        "type": "service_account",
        "project_id": "p1",
        "private_key_id": "kid1",
        "private_key": "@@KEY@@",
        "client_email": EMAIL,
        "client_id": "123",
    }
    if token_uri is not None:
        d["token_uri"] = token_uri
    d.update(extra)
    return enc(d)


def enc(d):
    return json.dumps(d).replace('"@@KEY@@"', '"{{KEY}}"')


def au(**extra):
    d = {
        "type": "authorized_user",
        "client_id": "cid.apps.googleusercontent.com",
        "client_secret": "csecret",
        "refresh_token": "1//rt",
    }
    d.update(extra)
    return enc(d)


def route(method, host, path, status=200, body="", headers=None, status_text=None):
    r = {
        "method": method,
        "host": host,
        "path": path,
        "status": status,
        "headers": JSONH if headers is None else headers,
        "body": body,
    }
    return r


def tok(path="/token", host="{{HTTP}}", value="tok-1", status=200, body=None, headers=None):
    if body is None:
        body = json.dumps({"access_token": value, "token_type": "Bearer", "expires_in": 3599})
    return route("POST", host, path, status, body, headers)


GOOGLE_TOKEN = ("oauth2.googleapis.com", "/token")
IAM_PATH = "/v1/projects/-/serviceAccounts/" + TARGET + ":generateAccessToken"


def imp_ok(value="imp-tok", expire="2099-01-01T00:00:00Z", status=200, body=None):
    if body is None:
        body = json.dumps({"accessToken": value, "expireTime": expire})
    return route("POST", "iamcredentials.googleapis.com", IAM_PATH, status, body)


def md(path, body, status=200, headers=None):
    return route("GET", "{{HTTP}}", "/computeMetadata/v1/" + path, status, body,
                 {"Content-Type": "application/json"} if headers is None else headers)


MD_TOKEN = json.dumps({"access_token": "md-tok", "expires_in": 3599, "token_type": "Bearer"})
BQ_SCOPE_Q = "instance/service-accounts/default/token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fbigquery"
SP_SCOPE_Q = ("instance/service-accounts/default/token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform"
              "%2Chttps%3A%2F%2Fwww.googleapis.com%2Fauth%2Fspanner.data")
CP_SCOPE_Q = "instance/service-accounts/default/token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform"

scenarios = []


def add(name, service, env=None, files=None, routes=None, calls=1):
    scenarios.append({
        "name": name,
        "service": service,
        "env": env or {},
        "files": files or {},
        "routes": routes or [],
        "calls": calls,
    })


GAC = {"GOOGLE_APPLICATION_CREDENTIALS": "{{DIR}}/creds.json"}
WK = ".config/gcloud/application_default_credentials.json"
GCE = {"GCE_METADATA_HOST": "{{HTTP}}"}

for svc, p in (("bigquery", "bq"), ("spanner", "sp")):
    # service account key file
    add(f"{p}_sa_file", svc, GAC, {"creds.json": sa()}, [tok()], 2)
    add(f"{p}_sa_wellknown", svc, {}, {WK: sa()}, [tok()], 1)
    add(f"{p}_sa_pkcs1", svc, GAC, {"creds.json": sa().replace("{{KEY}}", "{{KEY1}}")}, [tok()], 1)
    add(f"{p}_sa_default_token_uri", svc, GAC, {"creds.json": sa(token_uri=None)},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0])], 1)
    add(f"{p}_sa_token_400", svc, GAC, {"creds.json": sa()},
        [tok(status=400, body='{"error":"invalid_grant","error_description":"Invalid JWT"}')], 1)
    add(f"{p}_sa_token_bad_json", svc, GAC, {"creds.json": sa()}, [tok(body="{oops")], 1)
    add(f"{p}_sa_token_type_error", svc, GAC, {"creds.json": sa()},
        [tok(body='{"access_token":5,"expires_in":3599}')], 1)
    add(f"{p}_sa_token_lower_bearer", svc, GAC, {"creds.json": sa()},
        [tok(body='{"access_token":"t","token_type":"bearer","expires_in":3599}')], 1)
    add(f"{p}_sa_token_no_expiry", svc, GAC, {"creds.json": sa()},
        [tok(body='{"access_token":"t","token_type":"Bearer"}')], 2)
    add(f"{p}_sa_missing_email", svc, GAC, {"creds.json": sa(client_email="")}, [tok()], 1)
    add(f"{p}_sa_missing_key", svc, GAC, {"creds.json": sa(private_key="")}, [tok()], 1)
    add(f"{p}_sa_empty_pem", svc, GAC,
        {"creds.json": sa(private_key="-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n")}, [tok()], 1)
    add(f"{p}_sa_field_type_error", svc, GAC, {"creds.json": '{"type":"service_account","private_key":5}'}, [], 1)
    add(f"{p}_sa_universe_other", svc, GAC, {"creds.json": sa(universe_domain="example.com")}, [tok()], 1)
    add(f"{p}_sa_quota_env", svc, dict(GAC, GOOGLE_CLOUD_QUOTA_PROJECT="qp-env"), {"creds.json": sa()}, [tok()], 1)
    add(f"{p}_sa_universe_env", svc, dict(GAC, GOOGLE_CLOUD_UNIVERSE_DOMAIN="example.com"),
        {"creds.json": sa(universe_domain="example.com")}, [tok()], 1)
    # file-level errors
    add(f"{p}_gac_missing", svc, {"GOOGLE_APPLICATION_CREDENTIALS": "{{DIR}}/nope.json"}, {}, [], 1)
    add(f"{p}_gac_dir", svc, {"GOOGLE_APPLICATION_CREDENTIALS": "{{DIR}}"}, {}, [], 1)
    add(f"{p}_gac_invalid_json", svc, GAC, {"creds.json": "not json"}, [], 1)
    add(f"{p}_gac_truncated", svc, GAC, {"creds.json": '{"type":"servi'}, [], 1)
    add(f"{p}_gac_type_number", svc, GAC, {"creds.json": '{"type":5}'}, [], 1)
    add(f"{p}_gac_array", svc, GAC, {"creds.json": "[1]"}, [], 1)
    add(f"{p}_gac_no_type", svc, GAC, {"creds.json": "{}"}, [], 1)
    add(f"{p}_gac_unknown_type", svc, GAC, {"creds.json": '{"type":"foo"}'}, [], 1)
    add(f"{p}_gac_type_case", svc, GAC, {"creds.json": sa().replace('"type"', '"TYPE"')}, [tok()], 1)
    add(f"{p}_gac_client_secret", svc, GAC,
        {"creds.json": json.dumps({"installed": {"client_id": "c", "redirect_uris": ["http://localhost"]}})}, [], 1)
    add(f"{p}_gac_gdch", svc, GAC, {"creds.json": '{"type":"gdch_service_account"}'}, [], 1)
    # authorized user (gcloud ADC)
    add(f"{p}_au_wellknown", svc, {}, {WK: au(quota_project_id="qp1")},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0], value="au-tok")], 2)
    add(f"{p}_au_token_uri_ignored", svc, GAC, {"creds.json": au(token_uri="http://{{HTTP}}/token")},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0], value="au-tok")], 1)
    add(f"{p}_au_invalid_grant", svc, GAC, {"creds.json": au()},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0], status=400,
             body='{"error":"invalid_grant","error_description":"Token has been expired or revoked."}')], 1)
    add(f"{p}_au_form_response", svc, GAC, {"creds.json": au()},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0],
             body="access_token=form-tok&token_type=Bearer&expires_in=3600",
             headers={"Content-Type": "application/x-www-form-urlencoded"})], 1)
    add(f"{p}_au_500_text", svc, GAC, {"creds.json": au()},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0], status=500, body="boom",
             headers={"Content-Type": "text/html"})], 1)
    add(f"{p}_au_missing_token", svc, GAC, {"creds.json": au()},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0], body='{"token_type":"Bearer"}')], 1)
    add(f"{p}_au_missing_secret", svc, GAC, {"creds.json": au(client_secret="")}, [], 1)
    add(f"{p}_au_missing_rt", svc, GAC, {"creds.json": au(refresh_token="")}, [], 1)
    # GOOGLE_APPLICATION_CREDENTIALS_JSON (golang.org/x/oauth2/google)
    add(f"{p}_gacjson", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": sa()}, {}, [tok()], 2)
    add(f"{p}_gacjson_audience", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": sa(audience="https://aud.example/")}, {}, [tok()], 1)
    add(f"{p}_gacjson_400", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": sa()}, {},
        [tok(status=400, body='{"error":"invalid_grant"}')], 1)
    add(f"{p}_gacjson_wrong_type", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": au()}, {}, [], 1)
    add(f"{p}_gacjson_invalid", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": "{x"}, {}, [], 1)
    add(f"{p}_gacjson_array", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": "[]"}, {}, [], 1)
    add(f"{p}_gacjson_field_error", svc,
        {"GOOGLE_APPLICATION_CREDENTIALS_JSON": '{"type":"service_account","delegates":"x"}'}, {}, [], 1)
    add(f"{p}_gacjson_empty_key", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": sa(private_key="")}, {}, [tok()], 1)
    add(f"{p}_gacjson_ignored_when_gac", svc,
        dict(GAC, GOOGLE_APPLICATION_CREDENTIALS_JSON="{x"), {"creds.json": sa()}, [tok()], 1)
    add(f"{p}_gacjson_tokentype_error", svc, {"GOOGLE_APPLICATION_CREDENTIALS_JSON": sa()}, {},
        [tok(body='{"access_token":"t","expires_in":"x"}')], 1)
    # impersonation (google.golang.org/api/impersonate)
    IMP = {"GOOGLE_IMPERSONATE_SERVICE_ACCOUNT": TARGET}
    add(f"{p}_imp_sa", svc, dict(GAC, **IMP), {"creds.json": sa()}, [tok(), imp_ok()], 2)
    # wave 12 audit: impersonation over a self-signed JWT (universe other than
    # googleapis.com) and id_token handling in x/oauth2/jwt's token response.
    add(f"{p}_imp_sa_universe_env", svc, dict(GAC, GOOGLE_CLOUD_UNIVERSE_DOMAIN="example.com", **IMP),
        {"creds.json": sa(universe_domain="example.com")}, [tok(), imp_ok()], 2)
    add(f"{p}_imp_sa_universe_google", svc, dict(GAC, GOOGLE_CLOUD_UNIVERSE_DOMAIN="googleapis.com", **IMP),
        {"creds.json": sa()}, [tok(), imp_ok()], 1)
    _claims = base64.urlsafe_b64encode(b'{"exp":4102444800,"iss":"x"}').decode().rstrip("=")
    add(f"{p}_imp_sa_id_token", svc, dict(GAC, **IMP), {"creds.json": sa()},
        [tok(body=json.dumps({"access_token": "t", "token_type": "Bearer", "expires_in": 3599,
                              "id_token": "aGVhZA." + _claims + ".c2ln"})), imp_ok()], 2)
    add(f"{p}_imp_sa_id_token_parts", svc, dict(GAC, **IMP), {"creds.json": sa()},
        [tok(body=json.dumps({"access_token": "t", "token_type": "Bearer", "id_token": "a.b"})), imp_ok()], 1)
    add(f"{p}_imp_sa_id_token_b64", svc, dict(GAC, **IMP), {"creds.json": sa()},
        [tok(body=json.dumps({"access_token": "t", "id_token": "a.!!!.c"})), imp_ok()], 1)
    add(f"{p}_imp_sa_id_token_json", svc, dict(GAC, **IMP), {"creds.json": sa()},
        [tok(body=json.dumps({"access_token": "t", "id_token": "a."
                              + base64.urlsafe_b64encode(b'{"exp":"x"}').decode().rstrip("=") + ".c"})),
         imp_ok()], 1)
    add(f"{p}_imp_au", svc, dict(GAC, **IMP), {"creds.json": au(token_uri="http://{{HTTP}}/token", quota_project_id="qp2")},
        [tok(value="au-tok"), imp_ok()], 1)
    add(f"{p}_imp_lifetime", svc, dict(GAC, GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME="1.5 h", **IMP),
        {"creds.json": sa()}, [tok(), imp_ok()], 1)
    add(f"{p}_imp_lifetime_bad", svc, dict(GAC, GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME="5x", **IMP),
        {"creds.json": sa()}, [], 1)
    add(f"{p}_imp_lifetime_13h", svc, dict(GAC, GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME="13h", **IMP),
        {"creds.json": sa()}, [], 1)
    add(f"{p}_imp_lifetime_zero", svc, dict(GAC, GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME="0s", **IMP),
        {"creds.json": sa()}, [tok(), imp_ok()], 2)
    add(f"{p}_imp_403", svc, dict(GAC, **IMP), {"creds.json": sa()},
        [tok(), imp_ok(status=403, body='{"error":{"code":403,"message":"denied"}}')], 1)
    add(f"{p}_imp_base_400", svc, dict(GAC, **IMP), {"creds.json": sa()},
        [tok(status=400, body='{"error":"invalid_grant"}')], 1)
    add(f"{p}_imp_au_400", svc, dict(GAC, **IMP), {"creds.json": au(token_uri="http://{{HTTP}}/token")},
        [tok(status=400, body='{"error":"invalid_grant","error_description":"Bad Request"}')], 1)
    add(f"{p}_imp_bad_expiry", svc, dict(GAC, **IMP), {"creds.json": sa()}, [tok(), imp_ok(expire="tomorrow")], 1)
    add(f"{p}_imp_no_creds", svc, IMP, {}, [], 1)
    add(f"{p}_imp_gac_missing", svc, dict(IMP, GOOGLE_APPLICATION_CREDENTIALS="{{DIR}}/nope.json"), {}, [], 1)
    add(f"{p}_imp_and_gacjson", svc, dict(IMP, GOOGLE_APPLICATION_CREDENTIALS_JSON=sa()), {}, [tok(), imp_ok()], 1)
    add(f"{p}_imp_and_gacjson_wk", svc, dict(IMP, GOOGLE_APPLICATION_CREDENTIALS_JSON=sa()), {WK: sa()}, [tok(), imp_ok()], 1)
    add(f"{p}_imp_quota_env", svc, dict(GAC, GOOGLE_CLOUD_QUOTA_PROJECT="qp-env", **IMP), {"creds.json": sa()},
        [tok(), imp_ok()], 1)
    add(f"{p}_imp_unknown_type", svc, dict(GAC, **IMP), {"creds.json": '{"type":"foo"}'}, [], 1)
    # metadata server
    add(f"{p}_md", svc, GCE, {}, [md(BQ_SCOPE_Q if svc == "bigquery" else SP_SCOPE_Q, MD_TOKEN)], 2)
    add(f"{p}_md_404", svc, GCE, {}, [md(BQ_SCOPE_Q if svc == "bigquery" else SP_SCOPE_Q, "not here", 404)], 1)
    add(f"{p}_md_5xx_retries", svc, GCE, {}, [], 1)
    add(f"{p}_md_bad_json", svc, GCE, {}, [md(BQ_SCOPE_Q if svc == "bigquery" else SP_SCOPE_Q, "{nope")], 1)
    add(f"{p}_md_incomplete", svc, GCE, {}, [md(BQ_SCOPE_Q if svc == "bigquery" else SP_SCOPE_Q, '{"access_token":"x"}')], 1)
    add(f"{p}_md_503_then_ok", svc, GCE, {},
        [md(BQ_SCOPE_Q if svc == "bigquery" else SP_SCOPE_Q, "unavailable", 503),
         md(BQ_SCOPE_Q if svc == "bigquery" else SP_SCOPE_Q, MD_TOKEN)], 1)
    add(f"{p}_md_imp", svc, dict(GCE, **IMP), {},
        [md("project/project-id", "proj-md", headers={"Content-Type": "application/text"}), md(CP_SCOPE_Q, MD_TOKEN), imp_ok()], 1)
    add(f"{p}_md_quota_env", svc, dict(GCE, GOOGLE_CLOUD_QUOTA_PROJECT="qp-env"), {},
        [md(BQ_SCOPE_Q if svc == "bigquery" else SP_SCOPE_Q, MD_TOKEN)], 1)
    add(f"{p}_no_creds", svc, {}, {}, [], 1)
    # impersonated_service_account file (cloud.google.com/go/auth)
    isa = {"type": "impersonated_service_account",
           "service_account_impersonation_url": "http://{{HTTP}}/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
           "delegates": ["d1@p.iam.gserviceaccount.com"], "source_credentials": "@@SRC@@"}
    isa_json = json.dumps(isa).replace('"@@SRC@@"', sa())
    add(f"{p}_isa", svc, GAC, {"creds.json": isa_json},
        [tok(), route("POST", "{{HTTP}}", "/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
                      200, json.dumps({"accessToken": "isa-tok", "expireTime": "2099-01-01T00:00:00Z"}))], 2)
    isa_au = json.dumps(isa).replace('"@@SRC@@"', au())
    add(f"{p}_isa_au", svc, GAC, {"creds.json": isa_au},
        [tok(*GOOGLE_TOKEN[1:], host=GOOGLE_TOKEN[0], value="au-tok"),
         route("POST", "{{HTTP}}", "/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
               500, "internal")], 1)
    add(f"{p}_isa_missing_src", svc, GAC,
        {"creds.json": json.dumps({"type": "impersonated_service_account", "service_account_impersonation_url": "http://x"})}, [], 1)
    add(f"{p}_isa_null_src", svc, GAC,
        {"creds.json": json.dumps({"type": "impersonated_service_account", "service_account_impersonation_url": "http://x",
                                   "source_credentials": None})}, [], 1)
    # external_account (workload identity federation)
    ea = {"type": "external_account", "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
          "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_url": "http://{{HTTP}}/sts",
          "credential_source": {"file": "{{DIR}}/subject.txt"}, "quota_project_id": "qp-ea"}
    sts_ok = route("POST", "{{HTTP}}", "/sts", 200, json.dumps({"access_token": "sts-tok", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": 3600}))
    add(f"{p}_ea_file", svc, GAC, {"creds.json": json.dumps(ea), "subject.txt": "  subject-jwt\n"}, [sts_ok], 2)
    ea_imp = dict(ea, service_account_impersonation_url="http://{{HTTP}}/imp", service_account_impersonation={"token_lifetime_seconds": 600},
                  client_id="cid", client_secret="csec")
    add(f"{p}_ea_file_imp", svc, GAC, {"creds.json": json.dumps(ea_imp), "subject.txt": "subject-jwt"},
        [sts_ok, route("POST", "{{HTTP}}", "/imp", 200, json.dumps({"accessToken": "ea-imp", "expireTime": "2099-01-01T00:00:00Z"}))], 1)
    ea_url = dict(ea, credential_source={"url": "http://{{HTTP}}/subject", "headers": {"metadata": "True", "X-Extra": "1"},
                                          "format": {"type": "json", "subject_token_field_name": "id_token"}})
    add(f"{p}_ea_url_json", svc, GAC, {"creds.json": json.dumps(ea_url)},
        [route("GET", "{{HTTP}}", "/subject", 200, json.dumps({"id_token": "url-subject"})), sts_ok], 1)
    add(f"{p}_ea_url_json_missing_field", svc, GAC, {"creds.json": json.dumps(ea_url)},
        [route("GET", "{{HTTP}}", "/subject", 200, json.dumps({"other": "x"}))], 1)
    add(f"{p}_ea_file_missing", svc, GAC, {"creds.json": json.dumps(ea)}, [], 1)
    add(f"{p}_ea_sts_400", svc, GAC, {"creds.json": json.dumps(ea), "subject.txt": "s"},
        [route("POST", "{{HTTP}}", "/sts", 400, '{"error":"invalid_grant"}')], 1)
    add(f"{p}_ea_no_audience", svc, GAC, {"creds.json": json.dumps(dict(ea, audience=""))}, [], 1)
    add(f"{p}_ea_no_source", svc, GAC, {"creds.json": json.dumps({k: v for k, v in ea.items() if k != "credential_source"})}, [], 1)
    add(f"{p}_ea_aws2", svc, GAC, {"creds.json": json.dumps(dict(ea, credential_source={"environment_id": "aws2"}))}, [], 1)
    add(f"{p}_ea_awsx", svc, GAC, {"creds.json": json.dumps(dict(ea, credential_source={"environment_id": "awsx"}))}, [], 1)
    add(f"{p}_ea_exec_no_cmd", svc, GAC, {"creds.json": json.dumps(dict(ea, credential_source={"executable": {}}))}, [], 1)
    add(f"{p}_ea_cert_bad", svc, GAC, {"creds.json": json.dumps(dict(ea, credential_source={"certificate": {}}))}, [], 1)
    add(f"{p}_ea_workforce_bad", svc, GAC, {"creds.json": json.dumps(dict(ea, workforce_pool_user_project="x"))}, [], 1)
    add(f"{p}_ea_bad_format", svc, GAC,
        {"creds.json": json.dumps(dict(ea, credential_source={"file": "{{DIR}}/subject.txt", "format": {"type": "xml"}})),
         "subject.txt": "s"}, [], 1)
    eau = {"type": "external_account_authorized_user", "audience": "//iam.googleapis.com/locations/global/workforcePools/p/providers/x",
           "client_id": "cid", "client_secret": "csec", "refresh_token": "rt", "token_url": "http://{{HTTP}}/sts"}
    add(f"{p}_eau", svc, GAC, {"creds.json": json.dumps(eau)},
        [route("POST", "{{HTTP}}", "/sts", 200, json.dumps({"access_token": "eau-tok", "expires_in": 3600, "refresh_token": "rt2"}))], 1)
    add(f"{p}_eau_invalid", svc, GAC, {"creds.json": json.dumps(dict(eau, client_secret=""))}, [], 1)

add("sp_emulator", "spanner", {"SPANNER_EMULATOR_HOST": "x"}, {}, [], 1)
add("sp_emulator_gacjson_bad", "spanner", {"SPANNER_EMULATOR_HOST": "x", "GOOGLE_APPLICATION_CREDENTIALS_JSON": "{x"}, {}, [], 1)

for s in scenarios:
    with open(os.path.join(SC, s["name"] + ".json"), "w") as f:
        json.dump(s, f, indent=2)
        f.write("\n")


# ---- batch oracles ----------------------------------------------------------------------
def b64(xs):
    return [base64.b64encode(x.encode("utf-8", "surrogateescape") if isinstance(x, str) else x).decode() for x in xs]


json_inputs = [
    "", " ", "x", "{", "{\"a\"", "{\"a\":", "{\"a\" 1}", "{\"a\":1,}", "[1,]", "tru", "trux", "nul", "fals",
    "-", "-x", "01", "1.", "1.x", "1e", "1e+", "\"abc", "\"a\\x\"", "\"\\u12g4\"", "\"a\nb\"", "{} x", "{}}",
    "[1 2]", "{\"type\":\"service_account\"}", "{\"TYPE\":\"x\",\"Type\":\"y\"}", "{\"ſcope\":1,\"type\":\"a\"}",
    "{\"type\":5}", "{\"type\":true}", "{\"type\":{}}", "{\"type\":[]}", "{\"type\":null}", "null", "[]", "5",
    "\"str\"", "{\"private_key\":5,\"type\":7}", "{\"type\":\"\\ud83d\\ude00\\ud800x\"}", "\ufeff{}",
    "{\"type\":\"a\\u0000b\"}", "{\"a\":1}\n", "{\"redirect_uris\":5}", "\u00ff", "\x01", "'", "\x80",
]
bad_utf8 = [b"{\"type\":\"a\xffb\"}", b"{\"type\":\"\xe2\x82\"}", b"\xff"]
cc_inputs = [
    "{\"web\":{\"redirect_uris\":[\"x\"]}}", "{\"web\":\"x\"}", "{\"web\":{\"redirect_uris\":[1]}}",
    "{\"installed\":{\"redirect_uris\":\"x\"}}", "{\"web\":null,\"installed\":{}}", "{\"web\":5}",
]
ea_inputs = [
    "{\"credential_source\":{\"headers\":{\"a\":1}}}", "{\"credential_source\":{\"headers\":[]}}",
    "{\"credential_source\":{\"executable\":{\"timeout_millis\":1.5}}}",
    "{\"credential_source\":{\"executable\":{\"timeout_millis\":\"5\"}}}",
    "{\"credential_source\":{\"format\":{\"type\":1}}}", "{\"service_account_impersonation\":{\"token_lifetime_seconds\":true}}",
    "{\"credential_source\":{\"certificate\":{\"use_default_certificate_config\":\"yes\"}}}",
    "{\"credential_source\":5}", "{\"credential_source\":{\"executable\":{\"timeout_millis\":99999999999999999999}}}",
]
isa_inputs = [
    "{\"source_credentials\":{\"a\": 1 }}", "{\"source_credentials\":null}", "{\"delegates\":[\"a\",null,\"b\"]}",
    "{\"delegates\":\"a\"}", "{\"scopes\":[1]}",
]
tok_inputs = [
    "{\"access_token\":\"a\",\"expires_in\":3600}", "{\"expires_in\":1.5}", "{\"expires_in\":\"1\"}",
    "{\"expires_in\":9223372036854775808}", "{\"expires_in\":-1}", "{\"error\":5}",
]
batches = {
    "json_typeonly": {"kind": "json", "target": "typeOnly", "inputs": b64(json_inputs) + b64(bad_utf8)},
    "json_sa": {"kind": "json", "target": "ServiceAccountFile", "inputs": b64(json_inputs) + b64(bad_utf8)},
    "json_cc": {"kind": "json", "target": "ClientCredentialsFile", "inputs": b64(cc_inputs)},
    "json_ea": {"kind": "json", "target": "ExternalAccountFile", "inputs": b64(ea_inputs)},
    "json_isa": {"kind": "json", "target": "ImpersonatedServiceAccountFile", "inputs": b64(isa_inputs)},
    "json_tokenjson": {"kind": "json", "target": "tokenJSON", "inputs": b64(tok_inputs)},
    "decoder_md": {"kind": "decoder", "target": "metadataTokenResp",
                   "inputs": b64(["", "   ", "{", "{\"access_token\":\"a\",\"expires_in\":5} trailing", "5 6",
                                  "{\"expires_in\":\"x\"}", "[1]", "{\"a\":1}}", "x", "tru", "-"])},
    "duration": {"kind": "duration", "inputs": [
        "300sec", "300s", "5m", "1h30m", "1.5h", "1.5 Hours", "-5s", "+5s", "5", "sec", "", "1.2.3s", ".5s", "5.s",
        "1d", "2w", "1h-30m", "10 minutes", "1e3s", "5MIN", "1mİn", "1 K", "3ns", "1us", "100ms", "12h", "12h1ns",
        "99999999999999999999h", "1" + "0" * 400 + "s", "5x", "-", "--5s", "5s5", " ", "0s", "0.0000000001s"]},
    "rfc3339": {"kind": "rfc3339", "inputs": [
        "2099-01-01T00:00:00Z", "1970-01-01T00:00:00Z", "2024-02-29T23:59:59.123456789Z", "2023-02-29T00:00:00Z",
        "2024-13-01T00:00:00Z", "2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z", "2024-01-01T00:00:60Z",
        "2024-01-01T00:00:00+05:30", "2024-01-01T00:00:00-08:00", "2024-01-01T00:00:00", "2024-01-01",
        "", "tomorrow", "2024-1-01T00:00:00Z", "2024-01-01T1:00:00Z", "2024-01-01T00:00:00Zjunk",
        "2024-01-01T00:00:00+25:00", "2024-01-01T00:00:00+05:61", "2024-01-01T00:00:00*05:00",
        "+024-01-01T00:00:00Z", "0000-01-01T00:00:00Z", "2024-01-01t00:00:00z", "2024-01-01T00:00:00,5Z",
        "2024-01-01T00:00:00.Z", "2024-01-01T00:00:00+0530", "2024-01-00T00:00:00Z", "2024-01-01T00:00:00.1234567891Z"]},
}
for name, b in batches.items():
    with open(os.path.join(BATCH, name + ".json"), "w") as f:
        json.dump(dict(b, service="batch"), f, indent=2)
        f.write("\n")
print(len(scenarios), "scenarios,", len(batches), "batches")
