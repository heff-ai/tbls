#!/usr/bin/env python3
"""github:// cases for go-gh's `gh auth token` step (ADR-020 item 5): no token in the
environment, so go-gh runs `GH_PATH` or `gh` from `PATH`. Each fake `gh` records what it saw
(arguments, stdin, fds, working directory, the whole environment in order) into
{{W}}/out/gh.rec, which e2e.py compares, and prints a token that reaches the fake API's
`Authorization` header (also compared).

usage: gen_cases_ghauth.py > cases.json; e2e.py <fakegh> cases.json results.json
"""
import json, sys
sys.path.insert(0, __import__('os').path.dirname(__file__))
from gen_cases import ok_routes, SMALL  # noqa: E402

REC = r'''#!/bin/sh
mkdir -p {{W}}/out
{
for a in "$@"; do printf 'arg=[%s]\n' "$a"; done
printf 'stdin=[%s]\n' "$(cat)"
printf 'fd0=%s\n' "$(readlink /proc/$$/fd/0)"
printf 'fd1=%s\n' "$(readlink /proc/$$/fd/1 | sed 's/pipe:.*/pipe/; s/[.][0-9]*$//')"
printf 'fd2=%s\n' "$(readlink /proc/$$/fd/2 | sed 's/pipe:.*/pipe/')"
printf 'fds=%s\n' "$(ls /proc/$$/fd | sort -n | tr '\n' ' ')"
printf 'cwd=%s\n' "$(pwd)"
tr '\0' '\n' < /proc/$$/environ | grep -v '^RUST_ANYTHING_FALLBACK_LOG='
} > {{W}}/out/gh.rec.$$
mv {{W}}/out/gh.rec.$$ {{W}}/out/gh.rec
'''


def gh(tail):
    return REC + tail


OK = gh("printf '  gho_fromgh\\t\\r\\n'\n")
cases = []


def case(name, env=None, xfiles=None, routes=None, **kw):
    e = {'GH_TOKEN': None, 'GITHUB_API_URL': 'https://{{TLS}}/', 'PATH': '{{W}}/bin:/usr/bin:/bin'}
    e.update(env or {})
    c = {'name': name, 'dsn': 'github://o/r/small.json', 'env': e,
         'routes': routes if routes is not None else ok_routes('small.json', SMALL),
         'xfiles': xfiles if xfiles is not None else {'bin/gh': OK}}
    c.update(kw)
    cases.append(c)


case('gh_on_path')
case('gh_path_env', env={'GH_PATH': '{{W}}/tools/mygh'}, xfiles={'tools/mygh': OK, 'bin/gh': gh('echo wrong\n')})
case('gh_path_env_bare_name', env={'GH_PATH': 'mygh', 'PATH': '/usr/bin:{{W}}/tools:/bin'}, xfiles={'tools/mygh': OK})
case('gh_path_env_bare_missing', env={'GH_PATH': 'nosuchgh'}, routes=[])
case('gh_path_env_missing', env={'GH_PATH': '{{W}}/nope/gh'}, routes=[])
case('gh_path_env_empty_uses_path', env={'GH_PATH': ''})
case('gh_path_env_relative', env={'GH_PATH': 'tools/mygh'}, xfiles={'tools/mygh': OK})
case('gh_path_env_dir', env={'GH_PATH': '{{W}}/bin'}, routes=[])
case('gh_exit_1', xfiles={'bin/gh': gh('echo "gh: not logged in" >&2; echo partial; exit 1\n')}, routes=[])
case('gh_signal', xfiles={'bin/gh': gh('echo tok; kill -9 $$\n')}, routes=[])
case('gh_empty_output', xfiles={'bin/gh': gh('printf " \\n\\t"\n')}, routes=[])
case('gh_no_output', xfiles={'bin/gh': gh('true\n')}, routes=[])
case('gh_stderr_noise', xfiles={'bin/gh': gh('i=0; while [ $i -lt 2000 ]; do echo "noise $i" >&2; i=$((i+1)); done; echo gho_x\n')})
case('gh_multiline_token', xfiles={'bin/gh': gh('printf "a\\nb\\n"\n')})
case('gh_unicode_space', xfiles={'bin/gh': gh('printf "\\302\\240gho_nbsp\\342\\200\\203\\n"\n')})
case('gh_not_executable', xmode={'bin/gh': 0o644}, routes=[])
case('gh_later_on_path', env={'PATH': '/usr/bin:/bin:{{W}}/bin'})
case('gh_relative_path_entry', env={'PATH': 'bin:/usr/bin:/bin'})
case('gh_empty_path_entry_cwd', env={'PATH': ':/usr/bin:/bin'}, xfiles={'gh': OK}, routes=[])
case('gh_dot_path_entry_cwd', env={'PATH': '.:/usr/bin:/bin'}, xfiles={'gh': OK}, routes=[])
case('gh_no_path', env={'PATH': None}, routes=[])
case('gh_enterprise_host', env={'GITHUB_API_URL': None, 'GH_HOST': 'localhost:{{TLSPORT}}'},
     routes=ok_routes('small.json', SMALL, prefix='/api/v3'))
case('gh_tenancy_host', env={'GITHUB_API_URL': None, 'GH_HOST': 'Foo.GHE.com'}, routes=[], timeout=30)
case('gh_token_env_wins', env={'GITHUB_TOKEN': 'envtok'})
case('gh_enterprise_token_env_wins', env={'GITHUB_API_URL': None, 'GH_HOST': 'localhost:{{TLSPORT}}', 'GH_ENTERPRISE_TOKEN': 'e'},
     routes=ok_routes('small.json', SMALL, prefix='/api/v3'))
case('gh_reads_stdin', xfiles={'bin/gh': gh('cat; echo tok_stdin\n')})
case('gh_app_fallback_decline', env={'GITHUB_APP_ID': '1', 'GITHUB_APP_PRIVATE_KEY': 'k'},
     xfiles={'bin/gh': gh('exit 4\n')}, routes=[], expect='declined')
case('gh_app_vars_but_gh_ok', env={'GITHUB_APP_ID': '1', 'GITHUB_APP_PRIVATE_KEY': 'k'})
case('gh_doc', cmd=['doc', '-f', '--er-format', 'mermaid'], post=['{{W}}/out'])
case('gh_env_order', env={'ZZZ': '1', 'AAA': '2', 'MMM': '3'})
case('gh_nul_free_huge_output', xfiles={'bin/gh': gh('head -c 200000 /dev/zero | tr "\\0" a; echo\n')}, routes=[])
json.dump(cases, sys.stdout, indent=1)
