#!/usr/bin/env python3
"""storeCachedToken after an SSO token refresh, against a local HTTP OIDC/SSO/DynamoDB stand-in:
cache file modes x umasks, unwritable cache dir, symlinked/hardlinked cache, cleaned HOME,
unknown token fields (a number declines before the refresh request): Go ./tbls vs the Rust
front door (exit, stdout, stderr, files with modes, requests seen).
usage: ssowrite_probe.py <scratch dir> [case substring]"""
import os, sys, json, re, shutil, subprocess, threading, hashlib, stat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls"; RUST = f"{ROOT}/rust/app/target/debug/tbls"
S = sys.argv[1]
ONLY = sys.argv[2] if len(sys.argv) > 2 else None
LOG = []


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, body, ctype="application/json"):
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        import zlib
        self.send_header("X-Amz-Crc32", str(zlib.crc32(b)))
        self.send_header("X-Amzn-Requestid", "R1")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        LOG.append(("GET", self.path.split("?")[0]))
        self.reply('{"roleCredentials":{"accessKeyId":"ASIASSO","secretAccessKey":"s","sessionToken":"t","expiration":4102444800000}}')

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0")); self.rfile.read(n)
        tgt = self.headers.get("X-Amz-Target", "")
        LOG.append(("POST", self.path, tgt))
        if self.path.startswith("/token"):
            self.reply('{"accessToken":"newtoken","expiresIn":3600,"refreshToken":"newrefresh","tokenType":"Bearer"}')
        else:
            self.reply('{"TableNames":[]}', "application/x-amz-json-1.0")


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
URL = f"http://127.0.0.1:{srv.server_address[1]}"
CFG = """[profile s]
sso_session = my
sso_account_id = 123456789012
sso_role_name = R
region = eu-west-1
[sso-session my]
sso_region = us-east-1
sso_start_url = https://x.invalid/start
"""
H_SES = hashlib.sha1(b"my").hexdigest()
TOKEN = ('{"accessToken": "old", "expiresAt": "2025-12-06T05:00:00Z", "refreshToken": "oldr", '
         '"clientId": "cid", "clientSecret": "cs", "registrationExpiresAt": "2099-03-01T00:00:00Z", '
         '"region": "us-east-1", "startUrl": "https://x.invalid/start", "extra": {"k": [true, null, "a<b"], "a": "&"}}')


def cases():
    for mode in [0o600, 0o644, 0o400, 0o000, 0o4755, 0o2700, 0o1644, 0o777, 0o7777, 0o200]:
        for um in [0o022, 0o000, 0o077]:
            yield f"mode={mode:o} umask={um:o}", {"mode": mode, "umask": um}
    yield "dir unwritable nocaps", {"mode": 0o600, "dirmode": 0o500, "nocaps": True}
    yield "file unreadable nocaps", {"mode": 0o000, "nocaps": True}
    yield "file readonly nocaps", {"mode": 0o400, "nocaps": True}
    yield "symlink cache", {"mode": 0o600, "symlink": True}
    yield "home h//", {"mode": 0o600, "home": "h//"}
    yield "home ./h/", {"mode": 0o600, "home": "./h/"}
    yield "hardlinked cache", {"mode": 0o640, "hardlink": True}
    yield "numeric unknown field", {"mode": 0o600, "token": TOKEN.replace('"a": "&"', '"a": 1.50')}
    yield "duplicate unknown field", {"mode": 0o600, "token": TOKEN.replace('"extra"', '"accesstoken"')}


TMPRE = re.compile(rb"\.tmp-\d+")
TIMERE = re.compile(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z")


def snapshot(d):
    out = {}
    for base, dirs, files in os.walk(d):
        for n in sorted(dirs + files):
            p = os.path.join(base, n)
            st = os.lstat(p)
            rel = TMPRE.sub(b".tmp-N", os.path.relpath(p, d).encode()).decode()
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(p))
            elif stat.S_ISREG(st.st_mode):
                try:
                    data = open(p, "rb").read()
                except OSError as e:
                    data = str(e).encode()
                out[rel] = (oct(st.st_mode), st.st_nlink, TIMERE.sub(b"<t>", data))
            else:
                out[rel] = (oct(st.st_mode),)
    return out


def run(binary, opts, work):
    subprocess.run(["chmod", "-R", "u+rwx", work], capture_output=True)
    shutil.rmtree(work, ignore_errors=True)
    cache = f"{work}/h/.aws/sso/cache"
    os.makedirs(cache)
    # Go's gosnowflake init mkdirs $HOME/.cache/snowflake (reported separately); pre-create it.
    os.makedirs(f"{work}/h/.cache/snowflake", mode=0o700)
    open(f"{work}/cfg", "w").write(CFG)
    target = f"{cache}/{H_SES}.json"
    if opts.get("symlink"):
        open(f"{work}/real.json", "w").write(TOKEN); os.chmod(f"{work}/real.json", opts["mode"])
        os.symlink("../../../../real.json", target)
    else:
        open(target, "w").write(opts.get("token", TOKEN)); os.chmod(target, opts["mode"])
    if opts.get("hardlink"):
        os.link(target, f"{work}/other.json")
    if "dirmode" in opts:
        os.chmod(cache, opts["dirmode"])
    env = {"PATH": "/usr/bin:/bin", "AWS_PROFILE": "s", "AWS_CONFIG_FILE": "cfg",
           "AWS_SHARED_CREDENTIALS_FILE": "nocreds", "AWS_EC2_METADATA_DISABLED": "true",
           "AWS_ENDPOINT_URL": URL, "AWS_ENDPOINT_URL_SSO": URL, "AWS_ENDPOINT_URL_SSO_OIDC": URL,
           "HOME": opts.get("home", "h"), "RUST_ANYTHING_FALLBACK_LOG": f"{S}/fl"}
    argv = [binary, "out", "dynamodb://eu-west-1", "-t", "json"]
    if opts.get("nocaps"):
        argv = ["setpriv", "--bounding-set=-all", "--"] + argv
    um = opts.get("umask", 0o022)
    LOG.clear()
    p = subprocess.run(argv, cwd=work, env=env, capture_output=True, stdin=subprocess.DEVNULL,
                       timeout=120, preexec_fn=lambda: os.umask(um))
    fl = f"{S}/fl"
    declined = os.path.exists(fl) and os.path.getsize(fl) > 0
    if os.path.exists(fl): os.remove(fl)
    subprocess.run(["chmod", "u+rwx", cache], capture_output=True)
    return (p.returncode, TMPRE.sub(b".tmp-N", p.stdout), TMPRE.sub(b".tmp-N", p.stderr),
            snapshot(work), list(LOG)), declined


res = {"identical": 0, "declined": 0, "mismatched": 0}
for name, opts in cases():
    if ONLY and ONLY not in name:
        continue
    g, _ = run(GO, opts, f"{S}/w"); r, dec = run(RUST, opts, f"{S}/w")
    if dec: print("   rust+fallback requests", r[4], "go", g[4])
    st = "declined" if dec else ("identical" if g == r else "mismatched")
    res[st] += 1
    print(f"{st:10} {name} (exit {g[0]}) {g[2][-150:]!r}", flush=True)
    if st == "mismatched":
        for i, w in enumerate(["exit", "stdout", "stderr", "files", "requests"]):
            if g[i] != r[i]:
                print(f"   {w}: go={str(g[i])[:600]}\n   {w}: rs={str(r[i])[:600]}")
subprocess.run(["chmod", "-R", "u+rwx", f"{S}/w"], capture_output=True)
print(json.dumps(res))
