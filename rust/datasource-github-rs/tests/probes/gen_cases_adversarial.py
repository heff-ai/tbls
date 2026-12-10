#!/usr/bin/env python3
"""Adversarial github:// end-to-end cases added by an independent verification pass (config
paths cleaned lexically, host and URL shapes, tokens, DSN shapes, tree modes, blob contents, raw
HTTP responses, rate limits, bodies that stall after the JSON value, connection reuse).

usage: gen_cases_adversarial.py > cases.json   (then e2e.py <fakegh> cases.json results.json)
"""
import base64, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_cases as G  # noqa: E402
from gen_cases import case, ok_routes, repo, branch, tree, ent, blob, SMALL, ROOT_ENTRIES, b64lines  # noqa: E402

G.cases.clear()
TR = "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d"
HOSTS = 'github.com:\n  oauth_token: cfgtok\n  user: u\n'
R = ok_routes()
CL = {"path": "/repos/o/r/branches/main", "action": "close"}


def withtree(entries, blobs, rep=None):
    return [{"path": "/repos/o/r", "body": rep or repo()}, ok_routes()[1], {"path": TR, "body": tree(entries)}] + \
        [{"path": "/repos/o/r/git/blobs/" + s, "body": b} for s, b in blobs]


def raw(status_line_and_headers, body=''):
    return [{"path": "/repos/o/r", "action": "raw", "body": status_line_and_headers + "\r\n" + body}]


# ---- adv ------------------------------------------------------------

# ---- config dir lexical cleaning / home ------------------------------------------------
case('a_cfgdir_dotdot_nonexist', env={'GH_TOKEN': None, 'GH_CONFIG_DIR': '{{W}}/nonexist/..'}, files={'hosts.yml': HOSTS})
case('a_xdg_dotdot_nonexist', env={'GH_TOKEN': None, 'XDG_CONFIG_HOME': '{{W}}/nonexist/..'}, files={'gh/hosts.yml': HOSTS})
case('a_home_empty_relative_cfg', env={'HOME': ''}, files={'.config/gh/hosts.yml': HOSTS})
case('a_home_empty_no_cfg', env={'HOME': ''})
case('a_cfgdir_is_file', env={'GH_CONFIG_DIR': '{{W}}/f'}, files={'f': 'x'})
case('a_cfgdir_set_empty_dir', env={'GH_CONFIG_DIR': '{{W}}/emptycfg'}, files={'emptycfg/other.txt': 'x'})
case('a_token_with_gh_path', env={'GH_PATH': '/nonexistent/gh'})
case('a_token_with_gh_on_path', env={'PATH': '{{W}}/bin:/usr/bin:/bin'}, files={'bin/gh': '#!/bin/sh\necho t\n'})
# ---- host / endpoint shapes ------------------------------------------------------------
case('a_gh_host_upper_localhost', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': 'LOCALHOST:{{TLSPORT}}', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=ok_routes(prefix='/api/v3'))
case('a_gh_host_trailing_slash', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': 'localhost:{{TLSPORT}}/', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=ok_routes(prefix='//api/v3'))
case('a_gh_host_with_query', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': 'localhost:{{TLSPORT}}/x?y', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=ok_routes(prefix='/x'))
case('a_gh_host_with_frag', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': 'localhost:{{TLSPORT}}#f', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=[])
case('a_gh_host_tenancy_localhost', env={'GITHUB_API_URL': None, 'GH_HOST': 'x.github.localhost:{{TLSPORT}}'}, routes=[])
case('a_gh_host_empty_port', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': 'localhost:', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=[])
case('a_gh_host_bad_port', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': 'localhost:99999', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=[])
case('a_gh_host_ipv6', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': '[::1]:{{TLSPORT}}', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=[])
case('a_api_url_frag', env={'GITHUB_API_URL': 'https://{{TLS}}/#frag'})
case('a_api_url_force_query', env={'GITHUB_API_URL': 'https://{{TLS}}/?'})
case('a_api_url_pct_space', env={'GITHUB_API_URL': 'https://{{TLS}}/a%20b'}, routes=ok_routes(prefix='/a b'))
case('a_api_url_pct_slash', env={'GITHUB_API_URL': 'https://{{TLS}}/a%2Fb'}, routes=ok_routes(prefix='/a/b'))
case('a_api_url_upper_scheme', env={'GITHUB_API_URL': 'HTTPS://{{TLS}}/'})
case('a_api_url_raw_space', env={'GITHUB_API_URL': 'https://{{TLS}}/a b/'}, routes=ok_routes(prefix='/a b'))
case('a_api_url_ipv6_refused', env={'GITHUB_API_URL': 'https://[::1]:{{TLSPORT}}/'}, routes=[])
case('a_api_url_localhost', env={'GITHUB_API_URL': 'https://localhost:{{TLSPORT}}/'})
case('a_api_url_empty_userinfo', env={'GITHUB_API_URL': 'https://@{{TLS}}/'})
case('a_api_url_dotdot_path', env={'GITHUB_API_URL': 'https://{{TLS}}/a/../'})
case('a_api_url_github_host_substring', env={'GITHUB_API_URL': 'https://{{TLS}}/github.com/'}, routes=ok_routes(prefix='/github.com'))
case('a_api_url_only_scheme', env={'GITHUB_API_URL': 'https:'}, routes=[])
case('a_api_url_opaque', env={'GITHUB_API_URL': 'https:foo'}, routes=[])
case('a_api_url_ctl', env={'GITHUB_API_URL': 'https://{{TLS}}/\x7f'}, routes=[])
# ---- tokens ----------------------------------------------------------------------------
case('a_token_newline', env={'GH_TOKEN': 'ab\ncd'}, routes=[])
case('a_token_utf8', env={'GH_TOKEN': 'tökén'})
case('a_token_tab_space', env={'GH_TOKEN': ' a\tb '})
case('a_token_only_enterprise_on_github', env={'GH_TOKEN': None, 'GITHUB_ENTERPRISE_TOKEN': 'x'}, routes=[])
case('a_app_id_bad_with_key', env={'GH_TOKEN': None, 'GITHUB_APP_ID': 'abc', 'GITHUB_APP_PRIVATE_KEY': 'k'}, routes=[])
# ---- DSN shapes ------------------------------------------------------------------------
case('a_dsn_leading_slash_path', dsn='github://o/r//schema.json')
case('a_dsn_empty_owner', dsn='github:///r/schema.json', routes=[])
case('a_dsn_empty_repo', dsn='github://o//schema.json', routes=[])
case('a_dsn_query_in_repo', dsn='github://o/r?x/schema.json', routes=[])
case('a_dsn_hash_in_repo', dsn='github://o/r#x/schema.json', routes=[])
case('a_dsn_pct_dotdot', dsn='github://o/%2e%2e/schema.json', routes=[])
case('a_dsn_pct_in_owner', dsn='github://o%2Fx/r/schema.json', routes=[])
case('a_dsn_bad_pct', dsn='github://o%zz/r/schema.json', routes=[])
case('a_dsn_unicode_path', dsn='github://o/r/スキーマ.json', routes=withtree([ent('スキーマ.json', 'u1')], [('u1', blob(SMALL))]))
case('a_dsn_file_and_dir_same_name', dsn='github://o/r/docs/schema.json', routes=withtree([ent('docs', 'd1'), ent('docs/schema.json', 'd2')], [('d2', blob(SMALL))]))
case('a_dsn_file_shadowing_dir', dsn='github://o/r/docs', routes=withtree([ent('docs', 'd1'), ent('docs/schema.json', 'd2')], [('d1', blob(SMALL))]))
case('a_dsn_dotslash', dsn='github://o/r/./schema.json')
case('a_dsn_space_path', dsn='github://o/r/my schema.json', routes=withtree([ent('my schema.json', 's1')], [('s1', blob(SMALL))]))
# ---- tree modes / types ----------------------------------------------------------------
case('a_mode_irregular_bit', routes=withtree([ent('schema.json', 'cccc', mode='2000000')], [('cccc', blob(SMALL))]))
case('a_mode_pipe_bit', routes=withtree([ent('schema.json', 'cccc', mode='200000000')], [('cccc', blob(SMALL))]))
case('a_mode_plus', routes=withtree([ent('schema.json', 'cccc', mode='+644')], [('cccc', blob(SMALL))]))
case('a_mode_underscore', routes=withtree([ent('schema.json', 'cccc', mode='100_644')], [('cccc', blob(SMALL))]))
case('a_mode_unicode', routes=withtree([ent('schema.json', 'cccc', mode='10é')], [('cccc', blob(SMALL))]))
case('a_mode_max', routes=withtree([ent('schema.json', 'cccc', mode='17777777777')], [('cccc', blob(SMALL))]))
case('a_type_upper_blob', routes=withtree([ent('schema.json', 'cccc', typ='BLOB')], [('cccc', blob(SMALL))]))
case('a_tree_truncated', routes=ok_routes(tr=tree(ROOT_ENTRIES, truncated=True)))
case('a_tree_entries_not_array', routes=ok_routes()[:2] + [{"path": TR, "body": '{"tree": "x"}'}])
case('a_tree_entry_path_null', routes=withtree([{"path": None, "type": "blob", "sha": "cccc", "mode": "100644"}], []))
# ---- blob content ----------------------------------------------------------------------
case('a_blob_upper_encoding', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": "eyJ9", "encoding": "BASE64"})}])
case('a_blob_b64_space', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": "eyJh IjoxfQ==", "encoding": "base64"})}])
case('a_blob_b64_crlf', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": b64lines(SMALL).replace('\n', '\r\n'), "encoding": "base64"})}])
case('a_blob_b64_nopad', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": base64.b64encode(SMALL.encode()).decode().rstrip('='), "encoding": "base64"})}])
case('a_blob_trailing_json', routes=ok_routes(content=SMALL + ' }} trailing garbage'))
case('a_blob_two_values', routes=ok_routes(content=SMALL + SMALL))
case('a_blob_bom', routes=ok_routes(content='﻿' + SMALL))
case('a_blob_json_array', routes=ok_routes(content='[]'))
case('a_blob_json_null', routes=ok_routes(content='null'))
case('a_blob_whitespace', routes=ok_routes(content='  \n '))
case('a_blob_repair_err', routes=ok_routes(content=json.dumps({"name": "x", "tables": [{"name": "a", "type": "TABLE", "columns": [{"name": "id", "type": "int"}]}],
                                                                "relations": [{"table": "a", "columns": ["id"], "parent_table": "missing", "parent_columns": ["id"], "def": "FK"}]})))
case('a_blob_content_number', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": '{"content": 5, "encoding": "base64"}'}])
case('a_blob_encoding_null', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": SMALL, "encoding": None})}])
case('a_blob_raw_null_content', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": None, "encoding": ""})}])
case('a_blob_b64_invalid_utf8_json', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": base64.b64encode(b'{"name":"\xff\xfe"}').decode(), "encoding": "base64"})}])
# ---- HTTP responses --------------------------------------------------------------------
case('a_raw_bad_content_length', routes=raw("HTTP/1.1 200 OK\r\nContent-Length: abc\r\n"))
case('a_raw_status_999', routes=raw("HTTP/1.1 999 Weird\r\nContent-Length: 2\r\n", "{}"))
case('a_raw_http10_close', routes=raw("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n", '{"default_branch":"main"}') + ok_routes()[1:])
case('a_raw_bad_gzip', routes=raw("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n", "hello"))
case('a_raw_chunked_trunc', routes=raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n", "10\r\n{\"default_bran"))
case('a_raw_no_status_text', routes=raw("HTTP/1.1 404\r\nContent-Length: 2\r\n", "{}"))
case('a_raw_status_lower', routes=raw("HTTP/1.1 20 OK\r\nContent-Length: 2\r\n", "{}"))
case('a_raw_header_no_colon', routes=raw("HTTP/1.1 200 OK\r\nBadHeader\r\nContent-Length: 2\r\n", "{}"))
case('a_raw_1xx_then_200', routes=raw("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 25\r\n", '{"default_branch":"main"}') + ok_routes()[1:])
case('a_err_html_json_ct', routes=[{"path": "/repos/o/r", "status": 500, "body": '{"message":"Server Error","errors":[{"resource":"R","field":"f","code":"c","message":"mm"}]}'}])
case('a_err_429_no_headers', routes=[{"path": "/repos/o/r", "status": 429, "body": '{"message":"too many"}'}])
case('a_err_403_rate_remaining_1', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Remaining": "1"}, "body": '{"message":"forbidden"}'}])
case('a_err_404_secondary_doc', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message":"m","documentation_url":"x/secondary-rate-limits"}'}])
case('a_err_401_otp_sms', routes=[{"path": "/repos/o/r", "status": 401, "headers": {"X-GitHub-OTP": "Required; sms"}, "body": '{"message":"otp"}'}])
case('a_err_big_body', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message":"' + 'x' * (1 << 20) + '"}'}])
case('a_err_body_exact_limit', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message":"' + 'y' * ((1 << 20) - 15) + '"}'}])
case('a_err_message_unicode', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message":"ü\\u0000\\ud800 x"}'}])
case('a_err_errors_obj', routes=[{"path": "/repos/o/r", "status": 422, "body": '{"message":"V","errors":{"a":1}}'}])
case('a_err_block_null', routes=[{"path": "/repos/o/r", "status": 451, "body": '{"message":"b","block":null}'}])
case('a_err_tree_403_after_ok', routes=ok_routes()[:2] + [{"path": TR, "status": 403, "body": '{"message":"nope"}'}])
case('a_err_blob_500', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "status": 500, "body": ''}])
case('a_redirect_308', routes=[{"path": "/repos/o/r", "status": 308, "headers": {"Location": "/r2"}}, {"path": "/r2", "body": repo()}] + ok_routes()[1:])
case('a_redirect_303_blob', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "status": 303, "headers": {"Location": "/b2"}}, {"path": "/b2", "body": blob(SMALL)}])
case('a_redirect_10', routes=[{"path": "/repos/o/r", "status": 302, "headers": {"Location": "/h1"}}] + [{"path": "/h%d" % i, "status": 302, "headers": {"Location": "/h%d" % (i + 1)}} for i in range(1, 10)] + [{"path": "/h10", "body": repo()}] + ok_routes()[1:])
case('a_redirect_location_token', routes=[{"path": "/repos/o/r", "status": 302, "headers": {"Location": "http://127.0.0.1:1/x?access_token=s&client_secret=c&a=b"}}])
case('a_redirect_branch_301', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "status": 301, "headers": {"Location": "/b2"}}, {"path": "/b2", "body": branch()}] + ok_routes()[2:])
case('a_rate_resource_search_zero', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4102444800", "X-RateLimit-Resource": "search"})] + ok_routes()[1:], timevar=True)
case('a_rate_remaining_neg', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "-1", "X-RateLimit-Reset": "4102444800"})] + ok_routes()[1:])
case('a_rate_reset_plus', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "+4102444800"})] + ok_routes()[1:], timevar=True)
case('a_rate_remaining_space', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": " 0", "X-RateLimit-Reset": "4102444800"})] + ok_routes()[1:], timevar=True)
case('a_rate_limit_err_used', routes=[{"path": "/repos/o/r", "status": 429, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4102444800", "X-RateLimit-Limit": "x"}, "body": 'not json'}], timevar=True)
case('a_secondary_retry_float', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"Retry-After": "1.5"}, "body": '{"message":"m","documentation_url":"x/secondary-rate-limits"}'}])
case('a_secondary_retry_and_reset', routes=[{"path": "/repos/o/r", "status": 429, "headers": {"Retry-After": "7", "X-RateLimit-Reset": "{{NOW+500}}"}, "body": '{"message":"m","documentation_url":"x#abuse-rate-limits"}'}])
# ---- json decoding ---------------------------------------------------------------------
case('a_json_repo_bom', routes=[{"path": "/repos/o/r", "body": '﻿' + repo()}])
case('a_json_repo_default_branch_null', routes=[{"path": "/repos/o/r", "body": '{"default_branch":null}'}, {"path": "/repos/o/r/branches/", "body": branch()}] + ok_routes()[2:])
case('a_json_repo_deep_nesting', routes=[{"path": "/repos/o/r", "body": '{"custom_properties":{"a":' + '[' * 20000 + ']' * 20000 + '}}'}])
case('a_json_repo_unicode_branch', routes=[{"path": "/repos/o/r", "body": repo('été')}, {"uri": "/repos/o/r/branches/%C3%A9t%C3%A9", "body": branch()}] + ok_routes()[2:])
case('a_json_repo_escaped_key', routes=[{"path": "/repos/o/r", "body": '{"default\\u005fbranch":"main"}'}] + ok_routes()[1:])
case('a_json_repo_owner_type', routes=[{"path": "/repos/o/r", "body": '{"owner": "x", "default_branch": "main"}'}])
case('a_json_branch_sha_slash', routes=ok_routes(b=branch(sha='a/b')))
case('a_json_branch_sha_empty', routes=ok_routes(b=branch(sha='')))
case('a_json_branch_sha_pct', routes=ok_routes(b=branch(sha='a%2e%2e')))
case('a_json_tree_sha_hash', routes=withtree([ent('schema.json', 'a#b')], []))
case('a_json_branch_gzip_bad', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "action": "raw", "body": "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc"}])
# ---- adv2 ------------------------------------------------------------
case('b_path_dotdot_gh_no_token', env={'GH_TOKEN': None, 'PATH': '{{W}}/nonexist/..:/usr/bin:/bin'}, files={'gh': '#!/bin/sh\necho t\n'}, routes=[])
case('b_path_empty_gh_in_cwd', env={'GH_TOKEN': None, 'PATH': ''}, files={'gh': '#!/bin/sh\necho t\n'}, routes=[])
case('b_path_emptyelem_gh_in_cwd', env={'GH_TOKEN': None, 'PATH': ':/usr/bin'}, files={'gh': '#!/bin/sh\necho t\n'}, routes=[])
case('b_cfgdir_trailing_slashes', env={'GH_CONFIG_DIR': '{{W}}/c//'}, files={'c/config.yml': 'x: 1\n'})
case('b_cfgdir_dotdot_no_file', env={'GH_CONFIG_DIR': '{{W}}/nonexist/..'})
case('b_xdg_relative', env={'XDG_CONFIG_HOME': 'rel/../xdg'}, files={'xdg/gh/hosts.yml': HOSTS})
case('b_home_dotdot', env={'HOME': '{{W}}/nope/..'}, files={'.config/gh/hosts.yml': HOSTS})
case('b_cfgdir_wins_over_xdg', env={'GH_CONFIG_DIR': '{{W}}/empty', 'XDG_CONFIG_HOME': '{{W}}/x'}, files={'x/gh/hosts.yml': HOSTS, 'empty/.keep': ''})
case('b_branch_hang', timeout=45, routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "action": "hang"}])
case('b_repo_unicode', dsn='github://o/ré/schema.json', routes=[])
case('b_path_pct_literal', dsn='github://o/r/a%20b.json', routes=withtree([ent('a%20b.json', 'p1')], [('p1', blob(SMALL))]))
case('b_api_url_pct_host', env={'GITHUB_API_URL': 'https://ex%C3%A4mple.invalid/'}, routes=[])
case('b_api_url_bad_port', env={'GITHUB_API_URL': 'https://{{TLS}}:/'}, routes=[])
case('b_api_url_host_pct_ascii', env={'GITHUB_API_URL': 'https://a%41.invalid/'}, routes=[])
case('b_precheck_past_reset', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1000"})] + ok_routes()[1:])
case('b_branch_ratelimit_ignored', routes=[ok_routes()[0], dict(ok_routes()[1], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4102444800"})] + ok_routes()[2:])
case('b_blob_precheck_from_tree_429', timevar=True, routes=ok_routes()[:2] + [dict(ok_routes()[2], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4102444800", "X-RateLimit-Limit": "60"})] + ok_routes()[3:])
case('b_doc_cmd_error', cmd=['doc', '-f'], post=['{{W}}/out'], routes=[])
case('b_diff_ok_vs_ok', cmd=['diff'], dsn='github://o/r/small.json', post=['github://o/r/small.json'], routes=[dict(r, times=0) for r in ok_routes('small.json', SMALL)])
case('b_ls_error', cmd=['ls', '--dsn'], routes=[{"path": "/repos/o/r", "status": 401, "body": '{"message":"Bad credentials"}'}])
case('b_out_dot', cmd=['out', '-t', 'dot'], dsn='github://o/r/small.json', routes=ok_routes('small.json', SMALL))
case('b_tree_huge_entries', routes=withtree([ent('f%d.json' % i, 's%d' % i) for i in range(3000)] + [ent('schema.json', 'cccc')], [('cccc', blob(SMALL))]))
case('b_repo_large_body', routes=[{"path": "/repos/o/r", "body": json.dumps({"default_branch": "main", "description": "z" * 3000000})}] + ok_routes()[1:])
case('b_err_json_errors_mixed', routes=[{"path": "/repos/o/r", "status": 400, "body": '{"message":"Bad","errors":[{"resource":"a","field":"b","code":"c","message":"d","extra":1},{"code":"x"}],"documentation_url":"u"}'}])
case('b_err_message_null', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message":null}'}])
case('b_err_204_on_blob', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "status": 204, "body": ''}])
case('b_tree_204', routes=ok_routes()[:2] + [{"path": TR, "status": 204, "body": ''}])
case('b_tree_empty_obj', routes=ok_routes()[:2] + [{"path": TR, "body": '{}'}])
case('b_blob_content_with_escapes', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": '{"content":"eyJuYW1lIjoiZ2gifQ\\u003d\\u003d","encoding":"base64"}'}])
case('b_blob_raw_json_unicode', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": '{"name":"日本","tables":[]}', "encoding": ""})}])
case('b_token_query_in_redirect_err', routes=[{"path": "/repos/o/r", "status": 302, "headers": {"Location": "https://127.0.0.1:1/x?token=a&token=b"}}])
case('b_redirect_to_unsupported_scheme', routes=[{"path": "/repos/o/r", "status": 302, "headers": {"Location": "ftp://x/y"}}])
case('b_redirect_empty_location', routes=[{"path": "/repos/o/r", "status": 301, "headers": {"Location": ""}, "body": '{"message":"m"}'}])
# ---- adv3 ------------------------------------------------------------
case('c_branch_stall_exact', timeout=50, routes=[R[0], dict(R[1], action='stall')] + R[2:])
case('c_branch_stall_small', timeout=50, routes=[R[0], {"path": "/repos/o/r/branches/main", "action": "stall", "body": '{"commit":{"sha":"7fd1a60b01f91b314f59955a4e4d4e80d8edf11d"}}'}] + R[2:])
case('c_branch_404_stall', timeout=50, routes=[R[0], {"path": "/repos/o/r/branches/main", "status": 404, "action": "stall", "body": '{"message":"Not Found"}'}])
case('c_branch_stall_trailing', timeout=50, routes=[R[0], dict(R[1], action='stall', body=R[1]['body'] + ' ')] + R[2:])
case('c_repo_stall_exact', timeout=50, routes=[dict(R[0], action='stall')] + R[1:])
case('c_blob_stall_exact', timeout=50, routes=R[:3] + [dict(R[3], action='stall')])
# ---- adv4 ------------------------------------------------------------
for nm, b in [('str', '"x"'), ('null', 'null'), ('true', 'true'), ('num', '5'), ('ws_obj', '  {"commit":{"sha":"q"}}'), ('obj_ws', '{"commit":{"sha":"q"}}\n'), ('arr', '[1]'), ('bad', '{"commit": x')]:
    case('d_branch_stall_' + nm, timeout=40, routes=[R[0], {"path": "/repos/o/r/branches/main", "action": "stall", "body": b}])
# ---- adv5 ------------------------------------------------------------
case('e_repo_stall_bad', timeout=50, routes=[{"path": "/repos/o/r", "action": "stall", "body": '{"default_branch": x'}])
case('e_repo_stall_num', timeout=50, routes=[{"path": "/repos/o/r", "action": "stall", "body": '17'}])
case('e_repo_stall_str', timeout=50, routes=[{"path": "/repos/o/r", "action": "stall", "body": '"s"'}])
case('e_tree_stall_exact', timeout=50, routes=R[:2] + [dict(R[2], action='stall')] + R[3:])
case('e_repo_404_stall', timeout=50, routes=[{"path": "/repos/o/r", "status": 404, "action": "stall", "body": '{"message":"Not Found"}'}])
case('e_blob_stall_typeerr', timeout=50, routes=R[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "action": "stall", "body": '{"size":"x"}'}])
case('e_repo_stall_partial_obj', timeout=50, routes=[{"path": "/repos/o/r", "action": "stall", "body": '{"default_branch": "main"'}])
# ---- adv6 ------------------------------------------------------------
case('g_close_after_small_repo', routes=[{"path": "/repos/o/r", "body": '{"default_branch":"main"}'}, CL])
case('g_close_after_trailing_ws', routes=[{"path": "/repos/o/r", "body": '{"default_branch":"main"}\n'}, CL])
case('g_close_after_gzip_repo', routes=[dict(R[0], gzip=True), CL])
case('g_close_after_gzip_small', routes=[{"path": "/repos/o/r", "body": '{"default_branch":"main"}', "gzip": True}, CL])
case('g_close_tree_after_branch', routes=R[:2] + [{"path": R[2]['path'], "action": "close"}])
case('g_close_blob_after_tree', routes=R[:3] + [{"path": R[3]['path'], "action": "close"}])
# Not a case: after a 5 KB chunked body with trailing spaces, how many times Go retries the
# closed branch request (1-3) depends on Go's own timing (body EOF seen or not, the dial race).
case('g_close_after_garbage_trailing', routes=[{"path": "/repos/o/r", "body": '{"default_branch":"main"}xyz'}, CL])
case('g_close_after_404_branch', routes=[R[0], {"path": "/repos/o/r/branches/main", "status": 404, "body": '{"message":"nf"}', "times": 1}, {"path": "/repos/o/r/branches/main", "action": "close"}])
if __name__ == '__main__':
    json.dump(G.cases, sys.stdout, indent=1)
