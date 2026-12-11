#!/usr/bin/env python3
"""Differential probe for `credential_process` (ADR-020 item 2): Go `./tbls` vs the Rust front
door (`rust/app/target/debug/tbls`, with RUST_ANYTHING_FALLBACK_LOG so a decline counts as
declined) on `dynamodb://` with a shared config whose profile runs a fake credential program.

The fake program (a shell script in a scratch directory) records what it saw: its arguments
(`$0` is the shell's `-c` view), stdin, fds 0-2, the working directory and the whole
environment in order, then prints the case's output. A plain-HTTP fake DynamoDB endpoint
(`AWS_ENDPOINT_URL`) records every request; the SigV4 `Authorization` header shows which
access key signed it, `X-Amz-Security-Token` the session token, `User-Agent` the credential
source feature codes. Compared: stdout, stderr, exit status, the recording and the requests
(SigV4 date/signature and invocation ids normalized).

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
        prog = os.path.join(bindir, 'cred')
        open(prog, 'w').write(REC + case.get('script', "printf '%s' '" + OK + "'\n"))
        os.chmod(prog, 0o755)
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
case('no_sh_on_path', env={'PATH': '{{W}}/home'})
case('empty_path', env={'PATH': ''})
case('env_creds_win', env={'AWS_ACCESS_KEY_ID': 'ENVAK', 'AWS_SECRET_ACCESS_KEY': 'ENVSK'})
case('grandchild_holds_stdout', script="(sleep 2; echo late >&2) & printf '%s' '" + OK + "'\n")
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
            if r['declined']:
                v = 'declined'
            else:
                v = 'identical' if all(g[k] == r[k] for k in ('stdout', 'stderr', 'code', 'rec', 'requests')) else 'mismatched'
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
