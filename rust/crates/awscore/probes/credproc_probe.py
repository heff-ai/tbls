#!/usr/bin/env python3
"""Differential probe for `credential_process` (ADR-020 item 2): Go `./tbls` vs the Rust front
door (`rust/app/target/debug/tbls`, with RUST_ANYTHING_FALLBACK_LOG so a decline counts as
declined) on `dynamodb://` with a shared config whose profile runs a fake credential program.

The fake program (a shell script in a scratch directory) records what it saw: its arguments
(`$0` is the shell's `-c` view), stdin, fds 0-2, the working directory and the whole
environment in order, then prints the case's output. A plain-HTTP fake DynamoDB endpoint
(`AWS_ENDPOINT_URL`) records every request; the SigV4 `Authorization` header shows which
access key signed it, `X-Amz-Security-Token` the session token. Compared: stdout, stderr,
exit status, the recording and the requests (SigV4 date/signature and invocation ids
normalized). ADR-019: Go's `User-Agent` also names the credential source in its business
metrics (`m/...,v,w`) next to `os/`, `lang/`, `md/` and `exec-env/`; the port sends none of
them, so exactly those tokens are removed from Go's requests (only Go's) before comparing.

Deliberate deviation (ADR-020, RULES "never print credentials or secrets"): when the output
cannot be parsed, Go echoes it in the error, secret values included; the port masks the string
values of the `SecretAccessKey` / `SessionToken` members with `xxxxx`. The expected Rust
stdout/stderr is therefore Go's with `mask_secrets` applied (an independent Python implementation of
the same lexical rule), and every case also checks that no secret marker (`TOPSECRET`) ever
reaches the Rust side's stdout or stderr.

usage: credproc_probe.py [-j N] [--only a,b] [--slow]
"""
import http.server, json, os, re, shutil, subprocess, sys, tempfile, threading, zlib
from concurrent.futures import ThreadPoolExecutor

REPO = '/home/user/tbls'
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')

REC = r'''#!/bin/sh
{
for a in "$@"; do printf 'arg=[%s]\n' "$a"; done
printf 'fd0=%s\n' "$(readlink /proc/$$/fd/0 | sed 's/pipe:.*/pipe/')"
printf 'fd1=%s\n' "$(readlink /proc/$$/fd/1 | sed 's/pipe:.*/pipe/')"
printf 'fd2=%s\n' "$(readlink /proc/$$/fd/2 | sed 's/pipe:.*/pipe/')"
printf 'cwd=%s\n' "$(pwd)"
printf 'ppid_comm=%s\n' "$(cat /proc/$PPID/comm)"
tr '\0' '\n' < /proc/$$/environ | grep -v '^RUST_ANYTHING_FALLBACK_LOG='
} >> "$W/rec.txt"
'''

OK = '{"Version":1,"AccessKeyId":"AKIDPROC","SecretAccessKey":"SECRET","SessionToken":"TOKEN","Expiration":"2099-01-02T03:04:05Z"}'


SECRET_KEYS = ('secretaccesskey', 'sessiontoken')


def _str_end(s, i):
    j = i + 1
    while j < len(s):
        if s[j] == '\\':
            j += 2
        elif s[j] == '"':
            return j + 1, True
        else:
            j += 1
    return len(s), False


def mask_secrets(s):
    """Masks the string value of every SecretAccessKey / SessionToken member (case folded as
    encoding/json does), lexically: malformed and cut-off output too."""
    out, i = [], 0
    while i < len(s):
        if s[i] != '"':
            out.append(s[i])
            i += 1
            continue
        ke, kc = _str_end(s, i)
        out.append(s[i:ke])
        k = ke
        while k < len(s) and s[k] in ' \t\r\n':
            k += 1
        try:
            key = json.loads(s[i:ke]) if kc else ''
        except ValueError:
            key = s[i + 1:ke - 1]
        key = key.replace('\u017f', 's').replace('\u212a', 'k').lower() if isinstance(key, str) else ''
        if not kc or k >= len(s) or s[k] != ':' or key not in SECRET_KEYS:
            i = ke
            continue
        v = k + 1
        while v < len(s) and s[v] in ' \t\r\n':
            v += 1
        if v >= len(s) or s[v] != '"':
            i = ke
            continue
        ve, vc = _str_end(s, v)
        out.append(s[ke:v + 1] + 'xxxxx' + ('"' if vc else ''))
        i = ve
    return ''.join(out)


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(n).decode()
        self.server.log.append({'path': self.path, 'headers': sorted(
            [k.lower(), v] for k, v in self.headers.items()), 'body': body})
        target = self.headers.get('X-Amz-Target', '')
        if target.endswith('ListTables'):
            out = b'{"TableNames":[]}'
            self.send_response(200)
        else:
            out = b'<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>nope</Message></Error><RequestId>r1</RequestId></ErrorResponse>'
            self.send_response(403)
        self.send_header('Content-Type', 'application/x-amz-json-1.0' if target else 'text/xml')
        self.send_header('X-Amzn-Requestid', 'req-1')
        self.send_header('X-Amz-Crc32', str(zlib.crc32(out)))
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


SUBS = [
    (re.compile(r'\b\d{8}T\d{6}Z\b'), '<amzdate>'),
    (re.compile(r'Credential=([A-Za-z0-9]+)/\d{8}/'), r'Credential=\1/<date>/'),
    (re.compile(r'Signature=[0-9a-f]{64}'), 'Signature=<sig>'),
    (re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'), '<uuid>'),
    (re.compile(r'RoleSessionName=\d{19}\b'), 'RoleSessionName=<unix-nanos>'),
    (re.compile(r'SDK \d{4}/\d\d/\d\d \d\d:\d\d:\d\d'), 'SDK <stamp>'),
]

ADR019_DROPPED = ('os/', 'lang/', 'md/', 'exec-env/', 'm/')


def adr019_ua(v):
    """Go's aws-sdk-go-v2 User-Agent without the tokens ADR-019 drops."""
    if not v.startswith('aws-sdk-go-v2/'):
        return v
    return ' '.join(t for t in v.split(' ') if not t.startswith(ADR019_DROPPED))


def run(case, binary):
    work = tempfile.mkdtemp(prefix='credproc-')
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    srv.log = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        home = os.path.join(work, 'home')
        os.makedirs(home)
        bindir = os.path.join(work, 'bin')
        os.makedirs(bindir)
        progdir = os.path.join(work, case.get('progdir', 'bin'))
        os.makedirs(progdir, exist_ok=True)
        prog = os.path.join(progdir, 'cred')
        open(prog, 'w').write(REC + case.get('script', "printf '%s' '" + OK + "'\n"))
        os.chmod(prog, 0o755)
        for rel, (body, mode) in case.get('files', {}).items():
            fp = os.path.join(work, rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            open(fp, 'w').write(body.replace('{{W}}', work))
            os.chmod(fp, mode)
        cmd = case.get('cmd', prog).replace('{{W}}', work)
        cfg = '[profile p]\n' + case.get('extra', '') + 'credential_process = ' + cmd + '\n'
        open(os.path.join(work, 'config'), 'w').write(cfg)
        env = {'HOME': home, 'PATH': '/usr/bin:/bin', 'W': work, 'TZ': 'UTC',
               'AWS_CONFIG_FILE': os.path.join(work, 'config'),
               'AWS_SHARED_CREDENTIALS_FILE': os.path.join(work, 'nocreds'),
               'AWS_ENDPOINT_URL': 'http://127.0.0.1:%d' % port,
               'AWS_EC2_METADATA_DISABLED': 'true'}
        if not case.get('dsn_profile'):
            env['AWS_PROFILE'] = 'p'
        for k, v in case.get('env', {}).items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v.replace('{{W}}', work)
        fb = os.path.join(work, 'fallback.log')
        if binary == RUST:
            env['RUST_ANYTHING_FALLBACK_LOG'] = fb
        dsn = case.get('dsn', 'dynamodb://ap-northeast-1')
        stdin = case.get('stdin', '')
        try:
            p = subprocess.run([binary, 'out', '-t', 'json', dsn], cwd=work, env=env,
                               input=stdin.encode(), capture_output=True,
                               timeout=case.get('timeout', 60))
            out, err, code = p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace'), p.returncode
        except subprocess.TimeoutExpired:
            out, err, code = '', 'TIMEOUT', -999
        rec = open(os.path.join(work, 'rec.txt')).read() if os.path.exists(os.path.join(work, 'rec.txt')) else None
        declined = os.path.exists(fb) and os.path.getsize(fb) > 0
    finally:
        srv.shutdown()

    def norm(s):
        if s is None:
            return s
        s = s.replace(work, '{{W}}').replace(str(port), '{{PORT}}')
        for r, t in SUBS:
            s = r.sub(t, s)
        return s
    reqs = json.loads(norm(json.dumps(srv.log)))
    if binary == GO:
        for r in reqs:
            r['headers'] = [[k, adr019_ua(v) if k == 'user-agent' else v] for k, v in r['headers']]
    shutil.rmtree(work, ignore_errors=True)
    return {'stdout': norm(out), 'stderr': norm(err), 'code': code, 'rec': norm(rec),
            'requests': reqs, 'declined': declined}


C = []


def case(name, **kw):
    kw['name'] = name
    C.append(kw)


case('ok')
case('ok_no_expiration_no_token', script="echo '{\"Version\":1,\"AccessKeyId\":\"A2\",\"SecretAccessKey\":\"S2\"}'\n")
case('ok_account_id', script="echo '{\"Version\":1,\"AccessKeyId\":\"A2\",\"SecretAccessKey\":\"S2\",\"AccountId\":\"123456789012\"}'\n")
case('ok_lowercase_keys', script="echo '{\"version\":1,\"accesskeyid\":\"A3\",\"secretaccesskey\":\"S3\",\"sessiontoken\":\"T3\"}'\n")
case('ok_shell_features', cmd='{{W}}/bin/cred "a b" \'c\'"d" $HOME && true | cat', )
case('ok_env_expansion_in_cmd', cmd='$W/bin/cred ${AWS_PROFILE}')
case('ok_stdin_passthrough', script="read line; echo \"stdin=$line\" >> $W/rec.txt; printf '%s' '" + OK + "'\n", stdin='123456\n')
case('ok_stderr_passthrough', script="echo 'Enter MFA code:' >&2; printf '%s' '" + OK + "'\n")
case('ok_dsn_profile_overlay', dsn='dynamodb://ap-northeast-1?aws_profile=p', dsn_profile=True)
case('ok_env_order', env={'ZZZ': '1', 'AAA': '2'})
case('ok_trailing_spaces_cmd', cmd='  {{W}}/bin/cred   ')
case('ok_relative_cmd', cmd='bin/cred')
case('ok_cmd_on_path', cmd='cred', env={'PATH': '{{W}}/bin:/usr/bin:/bin'})
case('ok_assume_role', extra='role_arn = arn:aws:iam::123456789012:role/demo\n', env={'AWS_ENDPOINT_URL_STS': 'http://127.0.0.1:1'})
case('exit_1', script="echo 'boom' >&2; echo partial; exit 1\n")
case('exit_127_not_found', cmd='nosuchprogram --flag')
case('signal_killed', script="kill -9 $$\n")
case('invalid_json', script="echo x\n")
case('trailing_garbage', script="printf '%s x' '" + OK + "'\n")
case('empty_output', script="true\n")
case('null_json', script="echo null\n")
case('version_2', script="echo '{\"Version\":2,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\"}'\n")
case('version_string', script="echo '{\"Version\":\"1\",\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\"}'\n")
case('version_float', script="echo '{\"Version\":1.5,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\"}'\n")
case('missing_access_key', script="echo '{\"Version\":1,\"SecretAccessKey\":\"S\"}'\n")
case('missing_secret', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\"}'\n")
case('access_key_number', script="echo '{\"Version\":1,\"AccessKeyId\":5,\"SecretAccessKey\":\"S\"}'\n")
case('array_output', script="echo '[1,2]'\n")
case('unicode_output', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\\u00e9\",\"SecretAccessKey\":\"S\"}'\n")
case('json_with_newline_inside', script="printf '{\"Version\":1,\\n\"AccessKeyId\":\"A\",\\n\"SecretAccessKey\":\"S\"}\\n'\n")
case('large_stdout_noise', script="i=0; while [ $i -lt 3000 ]; do echo \"line $i\" >&2; i=$((i+1)); done; printf '%s' '" + OK + "'\n")
case('expiration_past', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\",\"Expiration\":\"2001-01-01T00:00:00Z\"}'\n")
case('expiration_offset', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\",\"Expiration\":\"2099-01-01T00:00:00+09:00\"}'\n")
case('expiration_null', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\",\"Expiration\":null}'\n")
case('expiration_bad', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\",\"Expiration\":\"tomorrow\"}'\n")
case('expiration_number', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\",\"Expiration\":5}'\n")
for i, e in enumerate(['"2099-01-01T00:00:00"', '"2099-01-01T24:00:00Z"', '"2099-01-01T00:00:00+24:00"',
                       '"2099-01-01 00:00:00Z"', '"2099-01-01T00:00:00,1Z"', 'true', '{}', '[]',
                       '"2099-01-01T0:00:00Z"', '"2099-02-30T00:00:00Z"', '"2096-02-29T00:00:00Z"', '""',
                       '"0000-01-01T00:00:00Z"', '"2099-01-01T00:00:00.1234567891Z"', '"2099-01-01T00:00:00Z "']):
    case('expiration_variant_%02d' % i, script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",\"SecretAccessKey\":\"S\",\"Expiration\":%s}'\n" % e)
for i, body in enumerate(['{"Expiration":"x","Version":"1"}', '{"Version":"1","Expiration":"x"}',
                          '{"Version":"1","Expiration":5}', '{"Expiration":5,"Version":"1"}',
                          '{"Expiration":5,"AccessKeyId":7}', '{"accesskeyid":[],"EXPIRATION":"y"}']):
    case('two_errors_%d' % i, script="echo '%s'\n" % body)
case('no_sh_on_path', env={'PATH': '{{W}}/home'})
case('empty_path', env={'PATH': ''})
case('env_creds_win', env={'AWS_ACCESS_KEY_ID': 'ENVAK', 'AWS_SECRET_ACCESS_KEY': 'ENVSK'})
case('grandchild_holds_stdout', script="(sleep 2; echo late >&2) & printf '%s' '" + OK + "'\n")
# Adversarial cases (wave 10 verification): secrets in echoed output, quoting, PATH tricks,
# huge/slow/malformed output.
SEC = '"SecretAccessKey":"TOPSECRET-1","SessionToken":"TOPSECRET-2"'
case('secret_bad_expiration', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",%s,\"Expiration\":\"tomorrow\"}'\n" % SEC)
case('secret_syntax_error', script="echo '{\"Version\":1,\"AccessKeyId\":\"A\",%s,}'\n" % SEC)
case('secret_cut_off', script="printf '%%s' '{\"Version\":1,\"SecretAccessKey\":\"TOPSECRET-3'\n")
case('secret_type_error', script="echo '{\"Version\":\"1\",%s}'\n" % SEC)
case('secret_lowercase_keys', script="echo '{\"secretaccesskey\":\"TOPSECRET-4\",\"sessiontoken\" : \"TOPSECRET-5\",\"Version\":[]}'\n")
case('secret_escaped_key', script="echo '{\"Secret\\u0041ccessKey\":\"TOPSECRET-6\",\"Version\":{}}'\n")
case('secret_valid_but_version_2', script="echo '{\"Version\":2,\"AccessKeyId\":\"A\",%s}'\n" % SEC)
case('secret_exit_nonzero', script="echo '{\"Version\":1,%s}'; echo 'warn' >&2; exit 3\n" % SEC)
case('space_in_program_dir', progdir='b in', cmd='"{{W}}/b in/cred" \'x y\' "$HOME"')
case('unquoted_space_in_program_dir', progdir='b in', cmd='{{W}}/b in/cred')
case('semicolon_and_redirect', cmd='true; {{W}}/bin/cred 2>/dev/null </dev/null')
case('command_substitution', cmd='{{W}}/bin/cred "$(echo sub)" `echo bq`')
case('leading_dash_command', cmd='-x')
case('glob_in_command', cmd='{{W}}/b?n/cr?d {{W}}/b*')
case('relative_sh_on_path', env={'PATH': 'fake:/usr/bin:/bin'},
     files={'fake/sh': ('#!/bin/sh\necho FAKE-SH-RAN >> {{W}}/rec.txt\n', 0o755)})
case('dot_path_entry_sh', env={'PATH': '.:/usr/bin:/bin'},
     files={'sh': ('#!/bin/sh\necho FAKE-SH-RAN >> {{W}}/rec.txt\n', 0o755)})
case('empty_path_entry_sh', env={'PATH': ':/usr/bin:/bin'},
     files={'sh': ('#!/bin/sh\necho FAKE-SH-RAN >> {{W}}/rec.txt\n', 0o755)})
case('absolute_fake_sh_first', env={'PATH': '{{W}}/fake:/usr/bin:/bin'},
     files={'fake/sh': ('#!/bin/sh\necho "FAKE-SH-RAN $*" >> {{W}}/rec.txt\nexec /bin/sh "$@"\n', 0o755)})
case('sh_not_executable_first', env={'PATH': '{{W}}/fake:/usr/bin:/bin'},
     files={'fake/sh': ('#!/bin/sh\necho FAKE >> {{W}}/rec.txt\n', 0o644)})
case('huge_valid_output', script="printf '%s' '" + OK[:-1] + ",' ; head -c 3000000 /dev/zero | tr '\\0' ' '; printf '\"X\":1}'\n")
case('huge_invalid_output', script="head -c 200000 /dev/zero | tr '\\0' 'a'\n")
case('slow_success', script="sleep 3; printf '%s' '" + OK + "'\n", timeout=60)
case('stdout_closed_early', script="exec 1>&-; sleep 1\n")
case('nul_in_output', script="printf '{\"Version\":1,\\000}'\n")
case('bom_output', script="printf '\\357\\273\\277%s' '" + OK + "'\n")
case('crlf_output', script="printf '%s\\r\\n' '" + OK + "'\n")
case('duplicate_members', script="echo '{\"Version\":1,\"AccessKeyId\":\"A1\",\"AccessKeyId\":\"A2\",\"SecretAccessKey\":\"S\"}'\n")
case('profile_cmd_with_crlf', cmd='{{W}}/bin/cred\r')
case('killed_by_sigterm', script="kill -TERM $$\n")
case('exit_255', script="exit 255\n")
if '--slow' in sys.argv:
    case('timeout_kill', script="sleep 70; printf '%s' '" + OK + "'\n", timeout=150)


def main():
    a = sys.argv[1:]
    jobs = int(a[a.index('-j') + 1]) if '-j' in a else 6
    cases = C
    if '--only' in a:
        only = a[a.index('--only') + 1].split(',')
        cases = [c for c in cases if c['name'] in only]
    tot = {'cases': 0, 'identical': 0, 'declined': 0, 'mismatched': 0}

    def one(c):
        return c, run(c, GO), run(c, RUST)
    with ThreadPoolExecutor(jobs) as ex:
        for c, g, r in ex.map(one, cases):
            tot['cases'] += 1
            # The deliberate deviation: Go's echoed secrets are masked on the Rust side.
            g['stdout'], g['stderr'] = mask_secrets(g['stdout']), mask_secrets(g['stderr'])
            leaked = 'TOPSECRET' in r['stdout'] + r['stderr']
            if leaked:
                print('   SECRET LEAKED on the Rust side')
            if r['declined']:
                v = 'declined'
            else:
                v = 'identical' if not leaked and all(g[k] == r[k] for k in ('stdout', 'stderr', 'code', 'rec', 'requests')) else 'mismatched'
            tot[v] += 1
            print('%-32s %-10s go=%s rust=%s %s' % (c['name'], v, g['code'], r['code'], g['stderr'].strip()[:150].replace('\n', ' | ')), flush=True)
            if v == 'mismatched':
                for k in ('stdout', 'stderr', 'code', 'rec', 'requests'):
                    if g[k] != r[k]:
                        print('   %s go:   %s' % (k, json.dumps(g[k])[:1500]))
                        print('   %s rust: %s' % (k, json.dumps(r[k])[:1500]))
    print('TOTAL', json.dumps(tot))
    sys.exit(1 if tot['mismatched'] else 0)


if __name__ == '__main__':
    main()
