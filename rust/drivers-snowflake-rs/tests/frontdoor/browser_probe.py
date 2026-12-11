#!/usr/bin/env python3
"""Differential proof of Snowflake browser sign-in (ADR-020 item 1): Go `./tbls` vs the Rust
front door (`rust/app/target/debug/tbls`, with RUST_ANYTHING_FALLBACK_LOG so a decline counts
as declined) for `authenticator=externalbrowser` and `authenticator=OAUTH_AUTHORIZATION_CODE`.

Each run gets a fresh scripted Snowflake endpoint (`examples/mock.rs`) and a fake browser
opener: an `xdg-open` script first on PATH that records what it was given (argv, stdin,
stdout/stderr targets, working directory, the whole environment in order) and then, in a
detached child, performs the case's callback against the loopback listener (raw HTTP; the
response, minus `Date`, is recorded). The callback port comes from the URL (console login:
`browser_mode_redirect_port`; OAuth: `redirect_uri`, whose `state` it echoes) or from the
mock's log (the IdP request's `BROWSER_MODE_REDIRECT_PORT`). Compared: stdout, stderr, exit
status, the opener's record, the callback responses and every request the mock saw (UUIDs,
random proof keys, PKCE values and timestamps normalized). `twice` cases run two commands in
one HOME (the ID token / OAuth token cache; both sides use the same mock port, which the cache
keys hash).

usage: browser_probe.py [-j N] [--only a,b]
needs: cargo build --example mock (MOCK=<path> to override the binary).
"""
import json, os, re, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import adr019  # noqa: E402
CRATE = os.path.abspath(os.path.join(HERE, '../..'))
REPO = os.path.abspath(os.path.join(CRATE, '../..'))
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')
MOCK = os.environ.get('MOCK', os.path.join(CRATE, 'target/debug/examples/mock'))
FX = os.path.join(CRATE, 'tests/fixtures')

OPENER = r'''#!/usr/bin/env python3
import json, os, re, socket, sys, time, urllib.parse
W = os.environ['BP_W']
def link(fd):
    try:
        return re.sub(r'pipe:\[\d+\]', 'pipe', os.readlink('/proc/self/fd/%d' % fd))
    except OSError as e:
        return 'err'
def inherited_fds():
    # Descriptors the opener inherited beyond 0-2 (a leaked listener would show as a socket).
    out = []
    for n in sorted(int(x) for x in os.listdir('/proc/self/fd')):
        if n > 2:
            try:
                out.append(re.sub(r'\[\d+\]', '', os.readlink('/proc/self/fd/%d' % n)))
            except OSError:
                pass
    return out
fds = inherited_fds()
rec = {'name': os.path.basename(sys.argv[0]), 'argv': sys.argv[1:], 'fd0': link(0), 'fd1': link(1),
       'fd2': link(2), 'cwd': os.getcwd(), 'fds': fds,
       'env': [k + '=' + v for k, v in os.environ.items() if k != 'RUST_ANYTHING_FALLBACK_LOG']}
mode = os.environ.get('BP_MODE', 'get')
print(os.environ.get('BP_STDOUT', ''), end='', flush=True)
sys.stderr.write(os.environ.get('BP_STDERR', ''))
url = sys.argv[1] if len(sys.argv) > 1 else ''
q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
port = None
state = ''
if 'browser_mode_redirect_port' in q:
    port = int(q['browser_mode_redirect_port'][0])
elif 'redirect_uri' in q:
    port = urllib.parse.urlsplit(q['redirect_uri'][0]).port
    state = q.get('state', [''])[0]
else:
    for l in open(os.environ['BP_LOG']):
        m = re.search(r'BROWSER_MODE_REDIRECT_PORT\\":\\"(\d+)', l)
        if m:
            port = int(m.group(1))
def listening(p):
    # The local addresses a LISTEN socket on port p is bound to (only loopback is allowed).
    found = []
    for fn in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            lines = open(fn).read().splitlines()[1:]
        except OSError:
            continue
        for l in lines:
            f = l.split()
            a, port_hex = f[1].rsplit(':', 1)
            if f[3] == '0A' and p is not None and int(port_hex, 16) == p:
                found.append(fn.rsplit('/', 1)[1] + ':' + a)
    return sorted(found)
rec['listen'] = listening(port)
with open(os.path.join(W, 'opener.jsonl'), 'a') as f:
    f.write(json.dumps(rec) + '\n')
reqs = {
    'get': ['GET /?token=SAML%2Bresp%3D%3D HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'get_null_origin': ['GET /?token=tok HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: null\r\n\r\n'],
    'get_origin_ok': ['GET /?token=tok HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: http://127.0.0.1:{M}\r\n\r\n'],
    'bad_then_get': ['GET /?token=x HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: http://evil.example\r\n\r\n',
                     'GET /x?token=y HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n',
                     'GET /?nottoken=y HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n',
                     'PUT /?token=y HTTP/1.1\r\nHost: localhost:{P}\r\nContent-Length: 0\r\n\r\n',
                     'POST / HTTP/1.1\r\nHost: localhost:{P}\r\nContent-Length: 7\r\n\r\ntoken=z',
                     'GET /?token= HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n',
                     'GET /?token=good&x=1 HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'post_json': ['OPTIONS / HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: http://127.0.0.1:{M}\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type\r\n\r\n',
                  'OPTIONS / HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: http://other:1\r\nAccess-Control-Request-Method: POST\r\n\r\n',
                  'POST / HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: http://127.0.0.1:{M}\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{"TOKEN":"json+tok"}'],
    'post_form': ['POST / HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: HTTP://127.0.0.1:{M}/\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n10\r\na=1&token=f%2Bo+\r\n0\r\n\r\n'],
    'bad_escape': ['GET /?token=%zz HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'none': [],
    'oauth': ['GET /?code=CODE1&state={S} HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_bad_state': ['GET /?code=CODE1&state=wrong HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_error': ['GET /?error=access_denied&error_description=no+%3Cway%3E&state={S} HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_garbage': ['garbage\r\n\r\n'],
    'replay': ['GET /?token=FIRST HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n',
               'GET /?token=SECOND HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'idle_then_get': ['IDLE', 'GET /?token=after-idle HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'post_no_origin': ['POST / HTTP/1.1\r\nHost: localhost:{P}\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{"token":"pnx"}'],
    'post_null_origin': ['POST / HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: null\r\nContent-Length: 9\r\n\r\ntoken=pno'],
    'two_origins': ['GET /?token=t2 HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: http://127.0.0.1:{M}\r\nOrigin: http://127.0.0.1:{M}\r\n\r\n'],
    'origin_port_mismatch': ['GET /?token=t3 HTTP/1.1\r\nHost: localhost:{P}\r\nOrigin: http://127.0.0.1:1\r\n\r\n'],
    'absolute_uri': ['GET http://localhost:{P}/?token=abs HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_replay': ['GET /?code=CODE1&state={S} HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n',
                     'GET /?code=CODE2&state={S} HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_garbage_first': ['hello\r\n\r\n', 'GET /?code=CODE1&state={S} HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_no_state': ['GET /?code=CODE1 HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_state_upper': ['GET /?code=CODE1&state={SU} HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_state_twice': ['GET /?state=wrong&code=CODE1&state={S} HTTP/1.1\r\nHost: localhost:{P}\r\n\r\n'],
    'oauth_post_body': ['POST / HTTP/1.1\r\nHost: localhost:{P}\r\nContent-Length: 20\r\n\r\ncode=CODE1&state={S}'],
}[mode]
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        time.sleep(float(os.environ.get('BP_DELAY', '0.3')))
        out = []
        idle = None
        for i, r in enumerate(reqs):
            if i and os.environ.get('BP_GAP'):
                time.sleep(float(os.environ['BP_GAP']))
            if r == 'IDLE':
                idle = socket.create_connection(('127.0.0.1', port), timeout=10)
                time.sleep(0.3)
                continue
            r = r.replace('{P}', str(port)).replace('{M}', os.environ.get('BP_MOCKPORT', '')).replace('{S}', state)
            r = r.replace('{SU}', state.upper())
            try:
                s = socket.create_connection(('127.0.0.1', port), timeout=10)
            except OSError as e:
                out.append('connect: %s' % type(e).__name__)
                continue
            s.sendall(r.encode())
            data = b''
            try:
                while True:
                    b = s.recv(65536)
                    if not b:
                        break
                    data += b
            except OSError:
                pass
            s.close()
            data = re.sub(rb'\r\nDate: [^\r]*', b'\r\nDate: <date>', data)
            out.append(data.decode('utf-8', 'replace'))
        with open(os.path.join(W, 'callback.json'), 'w') as f:
            json.dump(out, f)
    os._exit(0)
if os.environ.get('BP_OPENER_SLEEP'):
    time.sleep(float(os.environ['BP_OPENER_SLEEP']))
if os.environ.get('BP_SIGNAL'):
    import signal
    os.kill(os.getpid(), getattr(signal, os.environ['BP_SIGNAL']))
sys.exit(int(os.environ.get('BP_EXIT', '0')))
'''

UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
SUBS = [
    (re.compile(r'clientStartTime=\d+'), 'clientStartTime=<ms>'),
    (re.compile(r',"PLATFORM":\[[^\]]*\]'), ''),
    (re.compile(r'proof_key=[A-Za-z0-9%]+'), 'proof_key=<pk>'),
    (re.compile(r'"PROOF_KEY":"[A-Za-z0-9+/=]{44}"'), '"PROOF_KEY":"<pk>"'),
    (re.compile(r'code_challenge=[A-Za-z0-9_-]{43}'), 'code_challenge=<cc>'),
    (re.compile(r'code_verifier=[A-Za-z0-9_-]{43}'), 'code_verifier=<cv>'),
    (re.compile(r'(BROWSER_MODE_REDIRECT_PORT\\?":\\?")\d+'), r'\1<port>'),
    (re.compile(r'(browser_mode_redirect_port=)\d+'), r'\1<port>'),
    (re.compile(r'(127\.0\.0\.1%3A)\d+'), r'\1<port>'),
    (re.compile(r'(localhost:)\d+'), r'\1<port>'),
    (re.compile(r'^time=\S+ ', re.M), 'time=T '),
    (re.compile(r'Connection failed after \S+ milliseconds'), 'Connection failed after D milliseconds'),
    (re.compile(r'"timestamp":\d+'), '"timestamp":0'),
]


def norm(s, work, mport):
    s = s.replace(work, '{{W}}').replace('127.0.0.1:%d' % mport, '127.0.0.1:{{M}}')
    s = s.replace('BP_MOCKPORT=%d' % mport, 'BP_MOCKPORT={{M}}')
    s = s.replace('127.0.0.1%%3A%d' % mport, '127.0.0.1%3A{{M}}')
    s = UUID.sub('<uuid>', s)
    for r, t in SUBS:
        s = r.sub(t, s)
    return s


def scenario(c, d):
    base = json.load(open(os.path.join(FX, 'scenarios', c.get('scenario', 'empty_schema.json'))))
    if c.get('id_token'):
        for l in base['logins']:
            if l.get('body', {}).get('data'):
                l['body']['data']['idToken'] = c['id_token']
    if c.get('second_login_fail'):
        code, msg = c['second_login_fail']
        ok = base['logins'][0]
        base['logins'] = [ok, {'body': {'code': code, 'data': None, 'message': msg, 'success': False},
                               'status': 200}, ok]
    posts = base.setdefault('posts', {})
    posts['/session/authenticator-request'] = c.get('idp', [{'body': {
        'code': None, 'message': None, 'success': True,
        'data': {'ssoUrl': 'http://127.0.0.1:9/idp/sso?x=1', 'proofKey': 'PROOFKEY-1'}}}])
    posts['/oauth/token-request'] = c.get('token', [{'body': {
        'access_token': 'ACCESS-1', 'refresh_token': 'REFRESH-1', 'token_type': 'Bearer', 'expires_in': 600}}])
    p = os.path.join(d, 'scenario.json')
    json.dump(base, open(p, 'w'))
    return p


def free_port():
    import socket
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(c, binary, port=0, occ=0):
    work = tempfile.mkdtemp(prefix='sfbrowser-')
    home = os.path.join(work, 'home')
    bindir = os.path.join(work, 'bin')
    os.makedirs(home)
    os.makedirs(bindir)
    for name in c.get('openers', ['xdg-open']):
        p = os.path.join(bindir, name)
        open(p, 'w').write(OPENER)
        os.chmod(p, c.get('opener_mode', 0o755))
    pf, lf = os.path.join(work, 'port'), os.path.join(work, 'log')
    m = subprocess.Popen([MOCK, scenario(c, work), pf, lf, str(port)])
    for _ in range(400):
        if os.path.exists(pf) and open(pf).read().strip():
            break
        time.sleep(0.01)
    mport = int(open(pf).read())
    dsn = c.get('dsn', 'sf://tbls_user@127.0.0.1:{M}/MYDB/EMPTY?account=myaccount&protocol=http&authenticator=externalbrowser')
    dsn = dsn.replace('{M}', str(mport)).replace('{OCC}', str(occ))
    env = {'HOME': home, 'PATH': bindir + ':/usr/bin:/bin', 'TZ': 'UTC', 'BP_W': work, 'BP_LOG': lf,
           'BP_MOCKPORT': str(mport), 'SNOWFLAKE_DISABLE_PLATFORM_DETECTION': 'true'}
    for k, v in c.get('env', {}).items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = v.replace('{W}', work).replace('{BIN}', bindir)
    for name, body in c.get('extra_bins', {}).items():
        p = os.path.join(bindir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'w').write(body)
        os.chmod(p, 0o755)
    fb = os.path.join(work, 'fallback.log')
    if binary == RUST:
        env['RUST_ANYTHING_FALLBACK_LOG'] = fb
    outs = []
    for i in range(2 if c.get('twice') else 1):
        if i == 1:
            for k, v in c.get('env2', {}).items():
                env[k] = v
        try:
            p = subprocess.run([binary, 'out', '-t', 'json', dsn], cwd=work, env=env, stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=c.get('timeout', 60))
            outs.append([p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace'), p.returncode])
        except subprocess.TimeoutExpired:
            outs.append(['', 'TIMEOUT', -999])
    time.sleep(c.get('settle', 0.8))
    m.kill()
    m.wait()
    rd = lambda n: open(os.path.join(work, n)).read() if os.path.exists(os.path.join(work, n)) else None
    log = [json.loads(l) for l in open(lf)] if os.path.exists(lf) else []
    reqs = []
    for r in log:
        if r['target'].split('?')[0] == '/telemetry/send':
            continue
        hs = ['%s: %s' % (k, '<n>' if k.lower() == 'content-length' else v) for k, v in r['headers']]
        body = r['body'] if binary == RUST else adr019.go_body(r['body'])
        reqs.append('%s %s\n%s\n\n%s' % (r['method'], r['target'], '\n'.join(hs), body))
    cache = []
    for root, _, files in os.walk(home):
        for f in sorted(files):
            if f.endswith('.json'):
                cache.append(os.path.relpath(os.path.join(root, f), home) + ': ' + open(os.path.join(root, f)).read())
    n = lambda x: None if x is None else norm(x, work, mport).replace(str(occ) if occ else '\0', '{{OCC}}')
    # File and directory modes of the credential cache. Only directories that hold a file:
    # Go's package init creates ~/.cache/snowflake in every run, the port only when the cache
    # is used (deliberate deviation, DECISIONS.md ADR-019).
    for root, dirs, files in os.walk(home):
        for f in files:
            st = os.stat(os.path.join(root, f))
            cache.append('mode %s %o' % (os.path.relpath(os.path.join(root, f), home), st.st_mode & 0o777))
        for d in dirs:
            dp = os.path.join(root, d)
            if any(fs for _, _, fs in os.walk(dp)):
                cache.append('dirmode %s %o' % (os.path.relpath(dp, home), os.stat(dp).st_mode & 0o777))
    marker = rd('browser_env_ran')
    res = {'runs': [[n(o), n(e), c] for o, e, c in outs], 'opener': n(rd('opener.jsonl')),
           'callback': n(rd('callback.json')), 'requests': [n(r) for r in reqs], 'cache': [n(x) for x in cache]}
    res['declined'] = os.path.exists(fb) and os.path.getsize(fb) > 0
    res['browser_env_ran'] = marker
    # Secrets that must never reach tbls' own output (the opener's own output aside).
    res['leaks'] = [t for t in c.get('secrets', []) for o in outs if t in o[0] + o[1]]
    shutil.rmtree(work, ignore_errors=True)
    return res


C = []


def case(name, **kw):
    kw['name'] = name
    C.append(kw)


EB = 'sf://tbls_user@127.0.0.1:{M}/MYDB/EMPTY?account=myaccount&protocol=http&authenticator=externalbrowser'
OAC0 = 'sf://tbls_user@127.0.0.1:{M}/MYDB/EMPTY?account=myaccount&protocol=http&authenticator=OAUTH_AUTHORIZATION_CODE'
OAC = OAC0 + '&oauthClientId=cid&oauthClientSecret=sec'
case('eb_idp_get')
case('eb_null_origin', env={'BP_MODE': 'get_null_origin'})
case('eb_origin_ok', env={'BP_MODE': 'get_origin_ok'})
case('eb_bad_then_get', env={'BP_MODE': 'bad_then_get'})
case('eb_post_json', env={'BP_MODE': 'post_json'})
case('eb_post_form', env={'BP_MODE': 'post_form'})
case('eb_bad_escape', env={'BP_MODE': 'bad_escape'})
case('eb_console_login', dsn=EB + '&disableConsoleLogin=false')
case('eb_application', dsn=EB + '&application=MyApp')
case('eb_opener_stdout_stderr', env={'BP_STDOUT': 'Opening in existing browser session.\n', 'BP_STDERR': 'gio: warn\n'})
case('eb_opener_fails', env={'BP_EXIT': '3', 'BP_MODE': 'none'})
case('eb_no_opener', openers=[], env={'BP_MODE': 'none'})
case('eb_opener_not_executable', opener_mode=0o644, env={'BP_MODE': 'none'})
case('eb_x_www_browser', openers=['x-www-browser'])
case('eb_www_browser', openers=['www-browser'])
case('eb_relative_path_entry', env={'PATH': 'bin:/usr/bin:/bin'}, openers=['xdg-open'])
case('eb_timeout', dsn=EB + '&externalBrowserTimeout=2', env={'BP_MODE': 'none'}, timeout=30)
case('eb_idp_failure', idp=[{'body': {'code': '390190', 'data': None, 'message': 'SAML not configured', 'success': False}}])
# A 5xx IdP answer is retried with a random back-off until loginTimeout: the attempt count
# in the error is random in Go, so it is not a case here.
case('eb_idp_403', idp=[{'status': 403, 'body': {}}])
case('eb_idp_bad_url', idp=[{'body': {'code': None, 'message': None, 'success': True,
                                      'data': {'ssoUrl': 'ftp://idp/x', 'proofKey': 'pk'}}}])
case('eb_idp_unparsable_url', idp=[{'body': {'code': None, 'message': None, 'success': True,
                                             'data': {'ssoUrl': 'not a url', 'proofKey': 'pk'}}}])
case('eb_login_fails', scenario='err_login_failed.json')
case('eb_cache_twice', dsn=EB + '&clientStoreTemporaryCredential=true', id_token='IDTOKEN-1', twice=True)
case('eb_cache_rejected', dsn=EB + '&clientStoreTemporaryCredential=true', id_token='IDTOKEN-1', twice=True,
     env2={'BP_MODE': 'get'})
case('eb_cache_id_token_rejected', dsn=EB + '&clientStoreTemporaryCredential=true', id_token='IDTOKEN-1', twice=True,
     second_login_fail=('390195', 'The provided ID Token is invalid.'))
case('eb_cache_off_twice', dsn=EB + '&clientStoreTemporaryCredential=false', id_token='IDTOKEN-1', twice=True)
case('eb_no_user', dsn='sf://127.0.0.1:{M}/MYDB/EMPTY?account=myaccount&protocol=http&authenticator=externalbrowser&user=')
case('oac_no_client', dsn=OAC0, env={'BP_MODE': 'oauth'})
case('oac_basic', dsn=OAC, env={'BP_MODE': 'oauth'})
case('oac_client_creds', dsn=OAC0 + '&oauthClientId=c%20id&oauthClientSecret=s%3Ae&oauthScope=a+b&role=R1',
     env={'BP_MODE': 'oauth'})
case('oac_redirect_uri_port0', dsn=OAC + '&oauthRedirectUri=http%3A%2F%2F127.0.0.1%3A0%2Fcb&externalBrowserTimeout=3',
     env={'BP_MODE': 'oauth'})
case('oac_redirect_uri_fixed', dsn=OAC + '&oauthRedirectUri=http%3A%2F%2Flocalhost%3A48123%2Fcallback', env={'BP_MODE': 'oauth'})
case('oac_redirect_uri_bad_port', dsn=OAC + '&oauthRedirectUri=http%3A%2F%2F127.0.0.1%3Axx%2Fcb', env={'BP_MODE': 'oauth'})
case('oac_bad_state', dsn=OAC, env={'BP_MODE': 'oauth_bad_state'})
case('oac_error', dsn=OAC, env={'BP_MODE': 'oauth_error'})
case('oac_garbage', dsn=OAC, env={'BP_MODE': 'oauth_garbage'})
case('oac_token_error', dsn=OAC, env={'BP_MODE': 'oauth'},
     token=[{'status': 400, 'body': {'error': 'invalid_grant', 'error_description': 'bad code'}}])
case('oac_token_no_access', dsn=OAC, env={'BP_MODE': 'oauth'}, token=[{'body': {'token_type': 'Bearer'}}])
case('oac_single_use', dsn=OAC + '&enableSingleUseRefreshTokens=true', env={'BP_MODE': 'oauth'})
case('oac_timeout', dsn=OAC + '&externalBrowserTimeout=2', env={'BP_MODE': 'none'}, timeout=30)
case('oac_opener_fails', dsn=OAC, env={'BP_EXIT': '1', 'BP_MODE': 'none'})
case('oac_cache_twice', dsn=OAC + '&clientStoreTemporaryCredential=true', env={'BP_MODE': 'oauth'}, twice=True)
case('oac_cache_expired_refresh', dsn=OAC + '&clientStoreTemporaryCredential=true', env={'BP_MODE': 'oauth'},
     twice=True, second_login_fail=('390318', 'OAuth access token expired.'),
     token=[{'body': {'access_token': 'ACCESS-1', 'refresh_token': 'REFRESH-1', 'token_type': 'Bearer'}},
            {'body': {'access_token': 'ACCESS-2', 'refresh_token': 'REFRESH-2'}}])
case('oac_cache_refresh_fails', dsn=OAC + '&clientStoreTemporaryCredential=true', env={'BP_MODE': 'oauth'},
     twice=True, second_login_fail=('390303', 'Invalid OAuth access token.'),
     token=[{'body': {'access_token': 'ACCESS-1', 'refresh_token': 'REFRESH-1', 'token_type': 'Bearer'}},
            {'status': 400, 'body': {'error': 'invalid_grant'}},
            {'body': {'access_token': 'ACCESS-3', 'refresh_token': 'REFRESH-3'}}])
case('oac_external_idp', dsn=OAC + '&oauthAuthorizationUrl=http%3A%2F%2Fidp.example%2Fauth%3Fa%3D1'
     '&oauthTokenRequestUrl=http%3A%2F%2F127.0.0.1%3A{M}%2Foauth%2Ftoken-request', env={'BP_MODE': 'oauth'})


# 127.0.0.1 in /proc/net/tcp, ::1 and ::ffff:127.0.0.1 in /proc/net/tcp6.
LOOPBACK = ('0100007F', '00000000000000000000000001000000', '0000000000000000FFFF00000100007F')

# Adversarial cases (wave 10 verification).
BROWSER_ENV = '#!/bin/sh\necho ran > "$BP_W/browser_env_ran"\n'
case('adv_eb_replay', env={'BP_MODE': 'replay', 'BP_GAP': '1.5'}, secrets=['FIRST', 'SECOND'])
case('adv_eb_idle_preconnect', env={'BP_MODE': 'idle_then_get'})
case('adv_eb_post_no_origin', dsn=EB + '&externalBrowserTimeout=3', env={'BP_MODE': 'post_no_origin'}, timeout=30)
case('adv_eb_post_null_origin', dsn=EB + '&externalBrowserTimeout=3', env={'BP_MODE': 'post_null_origin'}, timeout=30)
case('adv_eb_two_origins', dsn=EB + '&externalBrowserTimeout=3', env={'BP_MODE': 'two_origins'}, timeout=30)
case('adv_eb_origin_port_mismatch', dsn=EB + '&externalBrowserTimeout=3', env={'BP_MODE': 'origin_port_mismatch'}, timeout=30)
case('adv_eb_absolute_uri', dsn=EB + '&externalBrowserTimeout=3', env={'BP_MODE': 'absolute_uri'}, timeout=30)
case('adv_eb_browser_env_ignored', env={'BROWSER': '{BIN}/mybrowser'}, extra_bins={'mybrowser': BROWSER_ENV})
case('adv_eb_browser_env_no_opener', openers=[], env={'BROWSER': '{BIN}/mybrowser', 'BP_MODE': 'none'},
     extra_bins={'mybrowser': BROWSER_ENV})
case('adv_eb_opener_slow', dsn=EB + '&externalBrowserTimeout=2', env={'BP_MODE': 'none', 'BP_OPENER_SLEEP': '4'}, timeout=30)
case('adv_eb_opener_signal', env={'BP_MODE': 'none', 'BP_SIGNAL': 'SIGTERM'})
case('adv_eb_opener_in_cwd_dot', openers=[], env={'PATH': '.:/usr/bin:/bin', 'BP_MODE': 'none'},
     extra_bins={'../xdg-open': OPENER})
case('adv_eb_empty_path_entry', openers=[], env={'PATH': ':/usr/bin:/bin', 'BP_MODE': 'none'},
     extra_bins={'../xdg-open': OPENER})
case('adv_eb_xdg_dir_not_file', openers=['x-www-browser'], extra_bins={'xdg-open/.keep': ''})
# (tracing=debug/info is declined by the port, ADR-019 logging list: the default level is used.)
case('adv_eb_secrets', secrets=['SAML+resp==', 'SAML%2Bresp'])
case('adv_eb_cache_secrets', dsn=EB + '&clientStoreTemporaryCredential=true', id_token='IDTOKEN-1',
     twice=True, secrets=['IDTOKEN-1'])
case('adv_oac_replay', dsn=OAC, env={'BP_MODE': 'oauth_replay', 'BP_GAP': '1.5'})
case('adv_oac_garbage_first', dsn=OAC, env={'BP_MODE': 'oauth_garbage_first'})
case('adv_oac_no_state', dsn=OAC, env={'BP_MODE': 'oauth_no_state'})
case('adv_oac_state_upper', dsn=OAC, env={'BP_MODE': 'oauth_state_upper'})
case('adv_oac_state_twice', dsn=OAC, env={'BP_MODE': 'oauth_state_twice'})
case('adv_oac_post_body', dsn=OAC, env={'BP_MODE': 'oauth_post_body'})
case('adv_oac_port_in_use_loopback', dsn=OAC + '&oauthRedirectUri=http%3A%2F%2F127.0.0.1%3A{OCC}%2Fcb',
     occupy='127.0.0.1', env={'BP_MODE': 'none'})
case('adv_oac_port_in_use_any', dsn=OAC + '&oauthRedirectUri=http%3A%2F%2F127.0.0.1%3A{OCC}%2Fcb',
     occupy='0.0.0.0', env={'BP_MODE': 'none'})
case('adv_eb_port_in_use_irrelevant', occupy='127.0.0.1')
case('adv_oac_secrets', dsn=OAC + '&clientStoreTemporaryCredential=true', env={'BP_MODE': 'oauth'},
     secrets=['ACCESS-1', 'REFRESH-1', 'CODE1'])
case('adv_oac_opener_slow', dsn=OAC + '&externalBrowserTimeout=2', env={'BP_MODE': 'none', 'BP_OPENER_SLEEP': '4'}, timeout=30)


def main():
    a = sys.argv[1:]
    jobs = int(a[a.index('-j') + 1]) if '-j' in a else 4
    cases = C
    if '--only' in a:
        only = a[a.index('--only') + 1].split(',')
        cases = [c for c in cases if c['name'] in only]
    tot = {'cases': 0, 'identical': 0, 'declined': 0, 'mismatched': 0}

    def one(c):
        # Both sides use the same mock port: the token cache keys hash the host and port.
        port = free_port()
        occ, sock = 0, None
        if c.get('occupy'):
            import socket
            sock = socket.socket()
            sock.bind((c['occupy'], 0))
            sock.listen(1)
            occ = sock.getsockname()[1]
        try:
            return c, run(c, GO, port, occ), run(c, RUST, port, occ)
        finally:
            if sock:
                sock.close()
    keys = ('runs', 'opener', 'callback', 'requests', 'cache', 'browser_env_ran')
    with ThreadPoolExecutor(jobs) as ex:
        for c, g, r in ex.map(one, cases):
            tot['cases'] += 1
            v = 'declined' if r['declined'] else ('identical' if all(g[k] == r[k] for k in keys) else 'mismatched')
            if r['leaks'] or any(a.split(':', 1)[1] not in LOOPBACK for o in (r['opener'] or '').splitlines()
                                 for a in json.loads(o).get('listen', [])):
                print('   SECURITY: leaks=%s opener=%s' % (r['leaks'], r['opener']))
                v = 'mismatched'
            tot[v] += 1
            last = g['runs'][-1]
            print('%-28s %-10s go=%s rust=%s %s' % (c['name'], v, [x[2] for x in g['runs']], [x[2] for x in r['runs']],
                                                    last[1].strip()[-140:].replace('\n', ' | ')), flush=True)
            if v == 'mismatched':
                for k in keys:
                    if g[k] != r[k]:
                        print('   %s go:   %s' % (k, json.dumps(g[k])[:2500]))
                        print('   %s rust: %s' % (k, json.dumps(r[k])[:2500]))
    print('TOTAL', json.dumps(tot))
    sys.exit(1 if tot['mismatched'] else 0)


if __name__ == '__main__':
    main()
