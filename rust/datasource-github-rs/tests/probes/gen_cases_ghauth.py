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
# Adversarial cases (wave 10 verification).
case('adv_gh_path_with_spaces', env={'GH_PATH': '{{W}}/my tools/g h'}, xfiles={'my tools/g h': OK})
case('adv_gh_path_dot_slash', env={'GH_PATH': './tools/mygh'}, xfiles={'tools/mygh': OK})
case('adv_gh_slow', xfiles={'bin/gh': gh('sleep 2; echo gho_slow\n')})
case('adv_gh_grandchild_holds_stdout', xfiles={'bin/gh': gh('(sleep 2; echo late) & echo gho_gc\n')})
case('adv_gh_sigterm', xfiles={'bin/gh': gh('kill -TERM $$\n')}, routes=[])
case('adv_gh_crlf_token', xfiles={'bin/gh': gh('printf "gho_crlf\\r\\n"\n')})
case('adv_gh_token_with_inner_space', xfiles={'bin/gh': gh('printf "gho a b\\n"\n')})
case('adv_gh_shell_metachar_host', env={'GITHUB_API_URL': None, 'GH_HOST': 'a;b$(x)'}, routes=[], timeout=30)
case('adv_gh_upper_host', env={'GITHUB_API_URL': None, 'GH_HOST': 'LOCALHOST:{{TLSPORT}}'},
     routes=ok_routes('small.json', SMALL, prefix='/api/v3'))
case('adv_gh_path_env_not_executable', env={'GH_PATH': '{{W}}/tools/mygh'}, xfiles={'tools/mygh': OK},
     xmode={'tools/mygh': 0o644}, routes=[])
case('adv_gh_fake_gh_in_relative_and_abs', env={'PATH': 'rel:{{W}}/bin:/usr/bin:/bin'},
     xfiles={'rel/gh': gh('echo WRONG-relative\n'), 'bin/gh': OK})
# gh configuration files (go-gh config.Read: DefaultHost, hosts.<host>.oauth_token).
HOSTS_SECURE = 'github.com:\n    users:\n        octocat:\n    git_protocol: https\n    user: octocat\n'
HOSTS_TOKEN = ('github.com:\n    users:\n        octocat:\n            oauth_token: gho_user\n'
               '    git_protocol: https\n    user: octocat\n    oauth_token: gho_cfgtok # from gh\n')
GH_DEFAULT_CONFIG = '''# The current version of the config schema
version: "1"
# What protocol to use when performing git operations. Supported values: ssh, https
git_protocol: https
# What editor gh should run when creating issues, pull requests, etc. If blank, will refer to environment.
editor:
# When to interactively prompt. This is a global config that cannot be overridden by hostname. Supported values: enabled, disabled
prompt: enabled
# A pager program to send command output to, e.g. "less". If blank, will refer to environment. Set the value to "cat" to disable the pager.
pager:
# Aliases allow you to create nicknames for gh commands
aliases:
    co: pr checkout
    igrep: '!gh issue list --label="$1" | grep "$2"'
# The path to a unix socket through which send HTTP connections. If blank, HTTP traffic will be handled by net/http.DefaultTransport.
http_unix_socket:
# What web browser gh should use when opening URLs. If blank, will refer to environment.
browser:
'''
CFG = 'home/.config/gh/'
case('cfg_hosts_secure_storage', files={CFG + 'hosts.yml': HOSTS_SECURE})
case('cfg_hosts_token', files={CFG + 'hosts.yml': HOSTS_TOKEN})
case('cfg_env_token_wins', env={'GITHUB_TOKEN': 'envtok'}, files={CFG + 'hosts.yml': HOSTS_TOKEN})
case('cfg_default_config_and_secure_hosts', files={CFG + 'config.yml': GH_DEFAULT_CONFIG, CFG + 'hosts.yml': HOSTS_SECURE})
case('cfg_config_yml_only', files={CFG + 'config.yml': GH_DEFAULT_CONFIG})
case('cfg_config_yml_hosts_first', files={CFG + 'config.yml': 'hosts:\n  github.com:\n    oauth_token: first\n',
                                           CFG + 'hosts.yml': HOSTS_TOKEN})
case('cfg_gh_config_dir', env={'GH_CONFIG_DIR': '{{W}}/ghc'}, files={'ghc/hosts.yml': HOSTS_TOKEN})
case('cfg_xdg_config_home', env={'XDG_CONFIG_HOME': '{{W}}/xdg'}, files={'xdg/gh/hosts.yml': HOSTS_TOKEN})
case('cfg_two_hosts_default_github', files={CFG + 'hosts.yml': HOSTS_TOKEN + 'ghe.example.com:\n    oauth_token: other\n'})
case('cfg_single_enterprise_host', env={'GITHUB_API_URL': None},
     subfiles={CFG + 'hosts.yml': 'localhost:{{TLSPORT}}:\n    oauth_token: ent_tok\n    user: me\n'},
     routes=ok_routes('small.json', SMALL, prefix='/api/v3'))
case('cfg_single_enterprise_host_secure', env={'GITHUB_API_URL': None},
     subfiles={CFG + 'hosts.yml': 'localhost:{{TLSPORT}}:\n    user: me\n'},
     routes=ok_routes('small.json', SMALL, prefix='/api/v3'))
case('cfg_single_enterprise_host_but_gh_host', env={'GH_HOST': 'github.com'},
     subfiles={CFG + 'hosts.yml': 'localhost:{{TLSPORT}}:\n    oauth_token: ent_tok\n'})
case('cfg_token_quoted', files={CFG + 'hosts.yml': "github.com:\n    oauth_token: 'gho_q''x'\n"})
case('cfg_token_double_quoted', files={CFG + 'hosts.yml': 'github.com:\n    oauth_token: "gho_dq"\n'})
case('cfg_token_null_tilde', files={CFG + 'hosts.yml': 'github.com:\n    oauth_token: ~\n'})
case('cfg_token_empty_value', files={CFG + 'hosts.yml': 'github.com:\n    oauth_token:\n'})
case('cfg_token_is_mapping', files={CFG + 'hosts.yml': 'github.com:\n    oauth_token:\n        x: y\n'})
case('cfg_hosts_scalar', files={CFG + 'hosts.yml': 'github.com: x\n'})
case('cfg_empty_hosts_file', files={CFG + 'hosts.yml': ''})
case('cfg_comment_only_hosts', files={CFG + 'hosts.yml': '# nothing\n\n'})
case('cfg_upper_host_key', files={CFG + 'hosts.yml': 'GitHub.com:\n    oauth_token: up\n'})
case('cfg_hosts_is_directory', dirs=[CFG + 'hosts.yml'])
case('cfg_hosts_unreadable_dir_with_token', dirs=[CFG + 'hosts.yml'], files={CFG + 'config.yml': 'hosts:\n  github.com:\n    oauth_token: c\n'})
case('cfg_two_space_indent', files={CFG + 'hosts.yml': 'github.com:\n  oauth_token: two\n  user: me\n'})
case('cfg_comments_everywhere', files={CFG + 'hosts.yml': '# head\ngithub.com: # host\n  # inner\n    oauth_token: cmt # trailing\n'})
case('adv_gh_hosts_yml_sequence_decline', files={CFG + 'hosts.yml': 'github.com:\n    users:\n        - octocat\n'},
     expect='declined')
case('adv_gh_hosts_yml_anchor_decline', files={CFG + 'hosts.yml': 'github.com: &h\n    oauth_token: x\n'},
     expect='declined')
case('adv_gh_invalid_yaml_but_irrelevant', env={'GH_HOST': 'github.com', 'GITHUB_TOKEN': 'envtok'},
     files={CFG + 'hosts.yml': 'github.com: [\n'})
json.dump(cases, sys.stdout, indent=1)
