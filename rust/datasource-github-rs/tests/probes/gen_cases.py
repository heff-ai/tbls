#!/usr/bin/env python3
"""Generates the github:// end-to-end cases (tests/fixtures/e2e_cases.json) for e2e.py.

usage: gen_cases.py > cases.json
"""
import base64, json, sys

SCHEMA = open('/home/user/tbls/sample/mysql/schema.json').read()
SMALL = json.dumps({"name": "gh", "tables": [{"name": "t", "type": "TABLE", "columns": [
    {"name": "id", "type": "int", "nullable": False}]}]})

TOKEN = 'ghp_dummytoken0000'
API = 'https://{{TLS}}/'


def b64lines(s):
    e = base64.b64encode(s.encode()).decode()
    return '\n'.join(e[i:i + 60] for i in range(0, len(e), 60)) + '\n'


def repo(default_branch='main', owner='o', name='r', extra=None):
    r = {
        "id": 1296269, "node_id": "MDEwOlJlcG9zaXRvcnkxMjk2MjY5", "name": name,
        "full_name": owner + "/" + name,
        "owner": {"login": owner, "id": 1, "node_id": "MDQ6VXNlcjE=", "avatar_url": "https://github.com/images/error/octocat_happy.gif",
                  "gravatar_id": "", "url": "https://api.github.com/users/" + owner, "type": "User", "site_admin": False},
        "private": False, "html_url": "https://github.com/" + owner + "/" + name, "description": "This your first repo!",
        "fork": False, "url": "https://api.github.com/repos/" + owner + "/" + name,
        "homepage": "https://github.com", "language": None, "forks_count": 9, "stargazers_count": 80,
        "watchers_count": 80, "size": 108, "default_branch": default_branch, "open_issues_count": 0,
        "is_template": False, "topics": ["octocat", "atom", "electron", "api"], "has_issues": True,
        "has_projects": True, "has_wiki": True, "has_pages": False, "has_downloads": True,
        "has_discussions": False, "archived": False, "disabled": False, "visibility": "public",
        "pushed_at": "2011-01-26T19:06:43Z", "created_at": "2011-01-26T19:01:12Z",
        "updated_at": "2011-01-26T19:14:43Z", "permissions": {"admin": False, "push": False, "pull": True},
        "allow_rebase_merge": True, "temp_clone_token": "", "allow_squash_merge": True,
        "allow_auto_merge": False, "delete_branch_on_merge": True, "allow_merge_commit": True,
        "subscribers_count": 42, "network_count": 0,
        "license": {"key": "mit", "name": "MIT License", "spdx_id": "MIT", "url": "https://api.github.com/licenses/mit", "node_id": "MDc6TGljZW5zZW1pdA=="},
        "forks": 1, "open_issues": 1, "watchers": 1,
        "security_and_analysis": {"advanced_security": {"status": "enabled"}, "secret_scanning": {"status": "enabled"}},
        "custom_properties": {"team": "x", "n": 1.5, "l": [1, None, {"a": True}]},
    }
    if extra:
        r.update(extra)
    return json.dumps(r, indent=2)


def branch(sha='7fd1a60b01f91b314f59955a4e4d4e80d8edf11d', name='main'):
    return json.dumps({
        "name": name,
        "commit": {"sha": sha, "node_id": "MDY6Q29tbWl0", "commit": {
            "author": {"name": "The Octocat", "email": "octocat@nowhere.com", "date": "2012-03-06T15:06:50-08:00"},
            "committer": {"name": "The Octocat", "email": "octocat@nowhere.com", "date": "2012-03-06T15:06:50-08:00"},
            "message": "Merge pull request #6", "tree": {"sha": "b4eecafa9be2f2006ce1b709d6857b07069b4608", "url": "https://x"},
            "url": "https://x", "comment_count": 77, "verification": {"verified": False, "reason": "unsigned", "signature": None, "payload": None}},
            "url": "https://x", "html_url": "https://x", "comments_url": "https://x",
            "author": {"login": "octocat", "id": 1}, "committer": {"login": "octocat", "id": 1},
            "parents": [{"sha": "553c2077f0edc3d5dc5d17262f6aa498e69d6f8e", "url": "https://x"}]},
        "_links": {"self": "https://x", "html": "https://x"},
        "protected": True,
        "protection": {"enabled": True, "required_status_checks": {"enforcement_level": "non_admins", "contexts": ["ci"], "checks": [{"context": "ci", "app_id": None}]}},
        "protection_url": "https://x"})


def tree(entries, sha='7fd1a60b01f91b314f59955a4e4d4e80d8edf11d', truncated=False):
    return json.dumps({"sha": sha, "url": "https://x", "tree": entries, "truncated": truncated})


def ent(path, sha, typ='blob', mode='100644', size=30):
    e = {"path": path, "mode": mode, "type": typ, "sha": sha, "url": "https://x/" + sha}
    if typ == 'blob':
        e["size"] = size
    return e


def blob(content, encoding='base64', sha='3d21ec53a331a6f037a91c368710b99387d012c1'):
    if encoding == 'base64' and content is not None:
        content = b64lines(content)
    return json.dumps({"content": content, "encoding": encoding, "url": "https://x", "sha": sha,
                       "size": 19, "node_id": "Q29udGVudCBvZiBibG9i"})


ROOT_ENTRIES = [ent('README.md', 'aaaa'), ent('docs', 'dddd', 'tree', '040000'),
                ent('docs/schema.json', 'bbbb'), ent('schema.json', 'cccc'),
                ent('sub', 'eeee', 'commit', '160000'), ent('link', 'ffff', 'blob', '120000'),
                ent('small.json', '1111')]


def ok_routes(path='schema.json', content=SCHEMA, sha='cccc', prefix='', b=None, rep=None, tr=None, extra=()):
    blob_sha = {'schema.json': 'cccc', 'docs/schema.json': 'bbbb', 'small.json': '1111'}.get(path, sha)
    return list(extra) + [
        {"path": prefix + "/repos/o/r", "body": rep or repo()},
        {"path": prefix + "/repos/o/r/branches/main", "body": b or branch()},
        {"path": prefix + "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": tr or tree(ROOT_ENTRIES)},
        {"path": prefix + "/repos/o/r/git/blobs/" + blob_sha, "body": blob(content)},
    ]


cases = []


def case(name, dsn='github://o/r/schema.json', env=None, routes=None, **kw):
    e = {'GH_TOKEN': TOKEN, 'GITHUB_API_URL': API}
    if env:
        e.update(env)
    c = {'name': name, 'dsn': dsn, 'env': e, 'routes': routes if routes is not None else ok_routes()}
    c.update(kw)
    cases.append(c)


# ---- success -------------------------------------------------------------------------------
case('ok_root')
case('ok_nested', dsn='github://o/r/docs/schema.json', routes=ok_routes('docs/schema.json'))
case('ok_small', dsn='github://o/r/small.json', routes=ok_routes('small.json', SMALL))
case('ok_doc_cmd', cmd=['doc', '-f', '--er-format', 'mermaid'], post=['{{W}}/out'], dsn='github://o/r/small.json', routes=ok_routes('small.json', SMALL))
case('ok_ls', cmd=['ls', '--dsn'], dsn='github://o/r/small.json', routes=ok_routes('small.json', SMALL))
case('ok_plain_http', env={'GITHUB_API_URL': 'http://{{PLAIN}}'})
case('ok_api_no_slash', env={'GITHUB_API_URL': 'https://{{TLS}}'})
case('ok_api_prefix', env={'GITHUB_API_URL': 'https://{{TLS}}/api/v3'}, routes=ok_routes(prefix='/api/v3'))
case('ok_api_prefix_slash', env={'GITHUB_API_URL': 'https://{{TLS}}/api/v3/'}, routes=ok_routes(prefix='/api/v3'))
case('ok_enterprise_localhost', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': 'localhost:{{TLSPORT}}',
                                     'GH_ENTERPRISE_TOKEN': 'ent1', 'GITHUB_ENTERPRISE_TOKEN': 'ent2'},
     routes=ok_routes(prefix='/api/v3'))
case('ok_enterprise_ip', env={'GITHUB_API_URL': None, 'GH_TOKEN': None, 'GH_HOST': '{{TLS}}',
                              'GITHUB_ENTERPRISE_TOKEN': 'ent2'}, routes=ok_routes(prefix='/api/v3'))
case('ok_enterprise_ignores_api_url', env={'GITHUB_API_URL': 'http://127.0.0.1:1/', 'GH_TOKEN': None,
                                           'GH_HOST': 'localhost:{{TLSPORT}}', 'GH_ENTERPRISE_TOKEN': 'e'},
     routes=ok_routes(prefix='/api/v3'))
case('ok_gh_host_github', env={'GH_HOST': 'github.com'})
case('ok_token_precedence_gh', env={'GH_TOKEN': 'first', 'GITHUB_TOKEN': 'second'})
case('ok_token_github_only', env={'GH_TOKEN': None, 'GITHUB_TOKEN': 'second'})
case('ok_token_empty_gh', env={'GH_TOKEN': '', 'GITHUB_TOKEN': 'second'})
case('ok_ignores_enterprise_token', env={'GH_TOKEN': None, 'GITHUB_TOKEN': 'gt', 'GH_ENTERPRISE_TOKEN': 'x'})
case('ok_https_proxy_ignored', env={'HTTPS_PROXY': 'http://127.0.0.1:1', 'HTTP_PROXY': 'http://127.0.0.1:1'})
case('ok_gzip', routes=[dict(r, gzip=True) for r in ok_routes()])
case('ok_branch_escaped', routes=[
    {"path": "/repos/o/r", "body": repo('feature/x y%z')},
    {"uri": "/repos/o/r/branches/feature%2Fx%20y%25z", "body": branch()},
] + ok_routes()[2:])
case('ok_repo_redirect_same_host', routes=[
    {"path": "/repos/o/r", "status": 301, "headers": {"Location": "/repositories/1296269"}, "body": '{"message":"Moved Permanently"}'},
    {"path": "/repositories/1296269", "body": repo()}] + ok_routes()[1:])
case('ok_repo_redirect_cross_host', routes=[
    {"path": "/repos/o/r", "status": 302, "headers": {"Location": "http://{{PLAIN}}/elsewhere?x=1"}},
    {"path": "/elsewhere", "body": repo()}] + ok_routes()[1:])
case('ok_tree_redirect_307', routes=ok_routes()[:2] + [
    {"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "status": 307, "headers": {"Location": "https://localhost:{{TLSPORT}}/t2"}},
    {"path": "/t2", "body": tree(ROOT_ENTRIES)}] + ok_routes()[3:])
case('ok_blob_plain_encoding', routes=ok_routes()[:3] + [
    {"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": SMALL, "encoding": ""})}])
case('ok_blob_no_encoding', routes=ok_routes()[:3] + [
    {"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": SMALL})}])
case('ok_trailing_garbage', routes=[{"path": "/repos/o/r", "body": repo() + ' }}garbage'}] + ok_routes()[1:])
case('ok_case_insensitive_keys', routes=[{"path": "/repos/o/r", "body": '{"Default_Branch":"main"}'}] + ok_routes()[1:])
case('ok_duplicate_tree_paths', routes=ok_routes()[:2] + [
    {"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d",
     "body": tree([ent('schema.json', 'zzzz'), ent('schema.json', 'cccc')])}] + ok_routes()[3:])
case('ok_rate_headers_fine', routes=[dict(r, headers={"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "4999", "X-RateLimit-Reset": "{{NOW+3600}}"}) for r in ok_routes()])
case('ok_x_from_cache', routes=[dict(r, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "{{NOW+3600}}", "X-From-Cache": "1"}) for r in ok_routes()])
case('ok_repo_204_empty', routes=[{"path": "/repos/o/r", "status": 204, "body": ""},
                                  {"path": "/repos/o/r/branches/", "body": branch()}] + ok_routes()[2:])
case('ok_repo_null', routes=[{"path": "/repos/o/r", "body": "null"},
                             {"path": "/repos/o/r/branches/", "body": branch()}] + ok_routes()[2:])
case('ok_owner_query_chars', dsn='github://o%41b/r/schema.json', routes=[])
case('ok_owner_with_space', dsn='github://o b/r/schema.json', routes=[])

# ---- ghfs: empty file system, lookups ------------------------------------------------------
case('fs_branch_404', routes=[ok_routes()[0]])
case('fs_branch_301', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "status": 301, "headers": {"Location": "/x"}}])
case('fs_branch_bad_json', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "body": '{"commit": '}])
case('fs_branch_type_error', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "body": '{"commit": {"sha": 5}}'}])
case('fs_branch_empty_body', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "body": ''}])
case('fs_branch_close', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "action": "close"}])
case('fs_branch_null', routes=[ok_routes()[0], {"path": "/repos/o/r/branches/main", "body": 'null'},
                               {"path": "/repos/o/r/git/trees/", "body": tree(ROOT_ENTRIES)}] + ok_routes()[3:])
case('fs_branch_dotdot', routes=[{"path": "/repos/o/r", "body": repo('..')}])
case('fs_no_default_branch', routes=[{"path": "/repos/o/r", "body": '{"name":"r"}'}])
case('fs_missing_file', dsn='github://o/r/nope.json')
case('fs_directory', dsn='github://o/r/docs')
case('fs_dot', dsn='github://o/r/.')
case('fs_trailing_slash', dsn='github://o/r/docs/')
case('fs_double_slash', dsn='github://o/r/docs//schema.json')
case('fs_empty_path', dsn='github://o/r/')
case('fs_tree_entry_not_blob', dsn='github://o/r/sub')
case('fs_symlink_mode_blob', dsn='github://o/r/link', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/ffff", "body": blob(SMALL)}])
case('fs_bad_mode', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": tree([ent('x', 'q', mode='10x644'), ent('schema.json', 'cccc')])}])
case('fs_mode_range', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": tree([ent('schema.json', 'cccc', mode='77777777777777777777777')])}])
case('fs_mode_empty', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": tree([{"path": "schema.json", "type": "blob", "sha": "cccc"}])}])
case('fs_mode_dirbit', expect='declined', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": tree([ent('schema.json', 'cccc', mode='20000000000')])}])
case('fs_tree_null_entries', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": '{"tree":[null, {"type":"blob","path":"schema.json","sha":"cccc","mode":"100644"}]}'}] + ok_routes()[3:])
case('fs_sha_traversal', routes=ok_routes(b=branch(sha='../x')))
case('fs_sha_query', routes=ok_routes(b=branch(sha='ab?c')))
case('fs_blob_sha_traversal', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": tree([ent('schema.json', 'a/../b')])}])
case('fs_blob_sha_colon', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": tree([ent('schema.json', 'x:y')])}])

# ---- blob errors ----------------------------------------------------------------------------
case('blob_unsupported_encoding', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": "x", "encoding": "utf-8"})}])
case('blob_null_content', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": None, "encoding": "base64"})}])
case('blob_bad_base64', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": "eyJh!!", "encoding": "base64"})}])
case('blob_bad_padding', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": "eyJhIjoxfQ=\n=x", "encoding": "base64"})}])
case('blob_empty_content', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": json.dumps({"content": "", "encoding": "base64"})}])
case('blob_invalid_schema_json', routes=ok_routes(content='{"name": "x", "tables": [}'))
case('blob_schema_type_error', routes=ok_routes(content='{"name": 1}'))
case('blob_null', expect='declined', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": 'null'}])
case('blob_type_error', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "body": '{"size": "x"}'}])
case('blob_404', routes=ok_routes()[:3])

# ---- API errors -----------------------------------------------------------------------------
case('err_repo_404', routes=[])
case('err_401', routes=[{"path": "/repos/o/r", "status": 401, "body": '{"message":"Bad credentials","documentation_url":"https://docs.github.com/rest","status":"401"}'}])
case('err_401_otp', routes=[{"path": "/repos/o/r", "status": 401, "headers": {"X-GitHub-OTP": "required; app"}, "body": '{"message":"Must specify two-factor authentication OTP code."}'}])
case('err_403_plain', routes=[{"path": "/repos/o/r", "status": 403, "body": '{"message":"Resource not accessible by integration"}'}])
case('err_rate_limit', timevar=True, routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "{{NOW+3600}}", "X-RateLimit-Used": "60"},
                                              "body": '{"message":"API rate limit exceeded for 1.2.3.4.","documentation_url":"https://docs.github.com/rest/overview/resources-in-the-rest-api#rate-limiting"}'}])
case('err_rate_limit_429', timevar=True, routes=[{"path": "/repos/o/r", "status": 429, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "{{NOW+30}}"}, "body": '{"message":"slow down"}'}])
case('err_rate_limit_no_reset', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Remaining": "0"}, "body": '{"message":"API rate limit exceeded"}'}])
case('err_rate_limit_past_reset', timevar=True, routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1000"}, "body": '{"message":"x"}'}])
case('err_rate_limit_bad_reset', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "abc"}, "body": '{"message":"x"}'}])
case('err_secondary_retry_after', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"Retry-After": "60"}, "body": '{"message":"You have exceeded a secondary rate limit.","documentation_url":"https://docs.github.com/rest/overview/rate-limits-for-the-rest-api#about-secondary-rate-limits"}'}])
case('err_secondary_abuse', routes=[{"path": "/repos/o/r", "status": 429, "headers": {"Retry-After": "3725"}, "body": '{"message":"abuse","documentation_url":"https://docs.github.com/rest#abuse-rate-limits"}'}])
case('err_secondary_retry_zero', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"Retry-After": "0"}, "body": '{"message":"m","documentation_url":"x/secondary-rate-limits"}'}])
case('err_secondary_retry_bad', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"Retry-After": "soon"}, "body": '{"message":"m","documentation_url":"x/secondary-rate-limits"}'}])
case('err_secondary_retry_huge', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"Retry-After": "99999999999999999999"}, "body": '{"message":"m","documentation_url":"x/secondary-rate-limits"}'}])
case('err_secondary_reset_hdr', timevar=True, routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Reset": "{{NOW+120}}"}, "body": '{"message":"m","documentation_url":"x/secondary-rate-limits"}'}])
case('err_rate_limit_reset_overflow', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "9223372036854775807"}, "body": '{"message":"x"}'}])
case('err_rate_limit_reset_huge', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "9000000000000000000"}, "body": '{"message":"x"}'}])
case('err_rate_limit_reset_very_negative', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "-9000000000000000000"}, "body": '{"message":"x"}'}])
case('err_precheck_reset_overflow', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "9223372036854775000"})] + ok_routes()[1:])
case('err_secondary_retry_negative', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"Retry-After": "-5"}, "body": '{"message":"m","documentation_url":"x#abuse-rate-limits"}'}])
case('err_secondary_retry_wrap', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"Retry-After": "9223372036"}, "body": '{"message":"m","documentation_url":"x#abuse-rate-limits"}'}])
case('err_secondary_reset_huge', routes=[{"path": "/repos/o/r", "status": 403, "headers": {"X-RateLimit-Reset": "99999999999999"}, "body": '{"message":"m","documentation_url":"x#abuse-rate-limits"}'}])
case('err_secondary_none', routes=[{"path": "/repos/o/r", "status": 403, "body": '{"message":"m","documentation_url":"x/secondary-rate-limits"}'}])
case('err_500_html', routes=[{"path": "/repos/o/r", "status": 500, "headers": {"Content-Type": "text/html"}, "body": '<html>oops</html>'}])
case('err_502_empty', routes=[{"path": "/repos/o/r", "status": 502, "body": ''}])
case('err_422_errors', routes=[{"path": "/repos/o/r", "status": 422, "body": json.dumps({"message": "Validation Failed", "errors": [{"resource": "Issue", "field": "title", "code": "missing_field"}, "plain string", None, {"code": "custom", "message": "m"}]})}])
case('err_422_bad_errors', routes=[{"path": "/repos/o/r", "status": 422, "body": json.dumps({"message": "Validation Failed", "errors": [1]})}])
case('err_422_bad_error_field', routes=[{"path": "/repos/o/r", "status": 422, "body": json.dumps({"message": "Validation Failed", "errors": [{"code": 1}]})}])
case('err_message_type', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message": 5}'}])
case('err_message_trailing', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message": "x"} y'}])
case('err_block_created', routes=[{"path": "/repos/o/r", "status": 451, "body": '{"message": "Repository access blocked", "block": {"reason": "tos", "created_at": "2016-03-17T15:39:46Z"}}'}])
case('err_block_bad_created', routes=[{"path": "/repos/o/r", "status": 451, "body": '{"message": "blocked", "block": {"reason": "tos", "created_at": true}}'}])
case('err_202', routes=[{"path": "/repos/o/r", "status": 202, "body": '{}'}])
case('err_3xx_no_location', routes=[{"path": "/repos/o/r", "status": 302, "body": '{"message":"x"}'}])
case('err_304', routes=[{"path": "/repos/o/r", "status": 304}])
case('err_redirect_loop', routes=[{"path": "/repos/o/r", "status": 302, "headers": {"Location": "/repos/o/r?again"}}])
case('err_redirect_bad_location', routes=[{"path": "/repos/o/r", "status": 301, "headers": {"Location": "http://[::1"}}])
case('err_redirect_dead_host', routes=[{"path": "/repos/o/r", "status": 301, "headers": {"Location": "http://127.0.0.1:1/x?token=secret"}}])
case('err_tree_404', routes=ok_routes()[:2])
case('err_tree_type', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": '{"tree": {"a": 1}}'}])
case('err_tree_null', expect='declined', routes=ok_routes()[:2] + [{"path": "/repos/o/r/git/trees/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d", "body": 'null'}])
case('err_tree_rate_precheck', timevar='all', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "{{NOW+3600}}"})] + ok_routes()[1:])
case('err_tree_rate_precheck_no_tz', timevar='all', expect='declined', env={'TZ': None}, routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "{{NOW+3600}}"})] + ok_routes()[1:])
case('err_blob_rate_precheck', timevar='all', routes=ok_routes()[:2] + [dict(ok_routes()[2], headers={"X-RateLimit-Reset": "{{NOW+600}}"})] + ok_routes()[3:])
case('err_precheck_fixed_reset', timevar=True, routes=[dict(ok_routes()[0], headers={"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4102444800"})] + ok_routes()[1:])
case('err_precheck_tz_colon_utc', timevar=True, env={'TZ': ':UTC'}, routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "253402300799"})] + ok_routes()[1:])
case('err_precheck_tz_empty', timevar=True, expect='declined', env={'TZ': ''}, routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "951782400999"})] + ok_routes()[1:])
case('err_precheck_remaining_absent', timevar=True, routes=[dict(ok_routes()[0], headers={"X-RateLimit-Reset": "4102444800"})] + ok_routes()[1:])
case('err_precheck_other_category', routes=[dict(ok_routes()[0], headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "{{NOW+3600}}"})] + ok_routes()[1:],
     env={'GITHUB_API_URL': 'https://{{TLS}}/search/'})

# ---- decode errors --------------------------------------------------------------------------
case('json_repo_syntax', routes=[{"path": "/repos/o/r", "body": '{"default_branch": }'}])
case('json_repo_truncated', routes=[{"path": "/repos/o/r", "body": '{"default_branch": "ma', "action": "truncate", "status": 200}])
case('json_repo_type', routes=[{"path": "/repos/o/r", "body": '{"default_branch": 1}'}])
case('json_repo_nested_type', routes=[{"path": "/repos/o/r", "body": '{"owner": {"login": 2}, "topics": [1]}'}])
case('json_repo_array', routes=[{"path": "/repos/o/r", "body": '[1,2]'}])
case('json_repo_bad_time', expect='declined', routes=[{"path": "/repos/o/r", "body": '{"created_at": "yesterday"}'}])
case('json_repo_time_bool', expect='declined', routes=[{"path": "/repos/o/r", "body": '{"created_at": true}'}])
case('json_repo_time_int', routes=[{"path": "/repos/o/r", "body": '{"created_at": 1300000000, "default_branch": "main"}'}] + ok_routes()[1:])
case('json_repo_type_then_time', routes=[{"path": "/repos/o/r", "body": '{"name": 1, "created_at": true}'}])
case('json_repo_big_float_iface', routes=[{"path": "/repos/o/r", "body": '{"custom_properties": {"a": 1e999}}'}])
case('json_repo_int_overflow', routes=[{"path": "/repos/o/r", "body": '{"id": 99999999999999999999}'}])
case('json_repo_float_int', routes=[{"path": "/repos/o/r", "body": '{"forks_count": 1.5}'}])
case('json_repo_bad_escape', routes=[{"path": "/repos/o/r", "body": '{"name": "\\q"}'}])
case('json_repo_empty_200', routes=[{"path": "/repos/o/r", "body": ''}, {"path": "/repos/o/r/branches/", "body": branch()}] + ok_routes()[2:])

# ---- network --------------------------------------------------------------------------------
case('net_refused', env={'GITHUB_API_URL': 'https://127.0.0.1:1/'}, routes=[])
case('net_close', routes=[{"path": "/repos/o/r", "action": "close"}])
case('net_raw_garbage', routes=[{"path": "/repos/o/r", "action": "raw", "body": "HELLO\r\n\r\n"}])
case('net_https_to_plain', env={'GITHUB_API_URL': 'https://{{PLAIN}}/'}, routes=[])
case('net_unknown_ca', env={'SSL_CERT_FILE': '/nonexistent/ca.pem'}, routes=[])
case('net_dns', env={'GITHUB_API_URL': 'https://tbls-probe.invalid/'}, routes=[])
case('net_bad_scheme', env={'GITHUB_API_URL': 'ftp://{{TLS}}/'}, routes=[])
case('net_no_scheme', env={'GITHUB_API_URL': 'localhost:8080'}, routes=[])
case('net_tenancy_dns', env={'GITHUB_API_URL': None, 'GH_HOST': 'tbls-probe-x.invalid.ghe.com'}, routes=[])
case('net_blob_truncated', routes=ok_routes()[:3] + [{"path": "/repos/o/r/git/blobs/cccc", "status": 200, "body": '{"content": "eyJ', "action": "truncate"}])
case('net_error_body_truncated', routes=[{"path": "/repos/o/r", "status": 404, "body": '{"message": "Not Found"}', "action": "truncate"}])

# ---- configuration --------------------------------------------------------------------------
case('cfg_invalid_dsn', dsn='github://o/r', routes=[])
case('cfg_invalid_dsn_owner', dsn='github://o', routes=[])
case('cfg_no_credentials', env={'GH_TOKEN': None}, routes=[])
case('cfg_enterprise_needs_enterprise_token', env={'GITHUB_API_URL': None, 'GH_HOST': 'localhost:{{TLSPORT}}'}, routes=[])
case('cfg_app_id_only', env={'GH_TOKEN': None, 'GITHUB_APP_ID': '1'}, routes=[])
case('cfg_app_key_only', env={'GH_TOKEN': None, 'GITHUB_APP_PRIVATE_KEY': 'k'}, routes=[])
case('cfg_app_both', expect='declined', env={'GH_TOKEN': None, 'GITHUB_APP_ID': '1', 'GITHUB_APP_PRIVATE_KEY': 'k'}, routes=[])
case('cfg_gh_on_path', expect='declined', env={'GH_TOKEN': None, 'PATH': '/usr/local/bin:/usr/bin:/bin'}, routes=[])
case('cfg_gh_path_env', expect='declined', env={'GH_TOKEN': None, 'GH_PATH': '/nonexistent/gh'}, routes=[])
case('cfg_gh_hosts_yml', expect='declined', files={'home/.config/gh/hosts.yml': 'github.com:\n  oauth_token: x\n'}, routes=[])
case('cfg_gh_config_dir', expect='declined', env={'GH_CONFIG_DIR': '{{W}}/ghc'}, files={'ghc/config.yml': 'git_protocol: https\n'}, routes=[])
case('cfg_api_url_parse_error', env={'GITHUB_API_URL': 'http://[::1'}, routes=[])
case('cfg_api_url_missing_scheme', env={'GITHUB_API_URL': '::'}, routes=[])
case('cfg_api_url_token_query', env={'GITHUB_API_URL': 'https://{{TLS}}/?token=abc&x=1'}, routes=[])
case('cfg_api_url_userinfo', expect='declined', env={'GITHUB_API_URL': 'https://u:p@{{TLS}}/'}, routes=[])
case('cfg_gh_host_space', env={'GITHUB_API_URL': None, 'GH_HOST': 'a b', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=[])
case('cfg_gh_host_upper_github', env={'GITHUB_API_URL': None, 'GH_HOST': 'GitHub.invalid', 'GH_ENTERPRISE_TOKEN': 'e'}, routes=[])
case('cfg_owner_colon', dsn='github://o:x/r/schema.json', routes=[])
case('cfg_owner_dotdot', dsn='github://../r/schema.json', routes=[])
case('cfg_dsn_tls', cmd=['out', '-t', 'json', '-c', '{{W}}/c.yml'], dsn='', files={'c.yml': 'dsn:\n  url: github://o/r/schema.json\n  tls:\n    verify: full\n'}, routes=[])

# ---- live (real api.github.com; a dummy token, never a user's) -----------------------------
case('live_default_endpoint_401', live=True, env={'GITHUB_API_URL': None, 'SSL_CERT_FILE': None, 'GH_TOKEN': 'ghp_dummy_not_a_real_token'},
     dsn='github://k1LoW/tbls/sample/mysql/schema.json', routes=[])
case('live_default_endpoint_401_diff', live=True, cmd=['diff'], env={'GITHUB_API_URL': None, 'SSL_CERT_FILE': None, 'GITHUB_TOKEN': 'dummy'},
     dsn='github://k1LoW/tbls/sample/mysql/schema.json', post=['github://k1LoW/tbls/sample/mysql/schema.json'], routes=[])

# ---- slow -------------------------------------------------------------------------------
case('slow_repo_hang', expect='declined', timeout=120, routes=[{"path": "/repos/o/r", "action": "hang"}])

if __name__ == '__main__':
    json.dump(cases, sys.stdout, indent=1)
