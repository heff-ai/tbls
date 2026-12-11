#!/usr/bin/env python3
"""Adversarial file errors and home paths for awscore (ELOOP, ENOTDIR, ENAMETOOLONG, EACCES via a
capability-less root, ENXIO/EIO declines, SSO/login cache kinds, odd HOME values, non-UTF-8
AWS_*/HOME values, which decline): Go ./tbls vs the Rust front door.
usage: adv_paths_probe.py <scratch dir> [case substring]  (needs setpriv)"""
import os, subprocess, sys, shutil, json, socket, hashlib
ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls"; RUST = f"{ROOT}/rust/app/target/debug/tbls"
S = sys.argv[1]
ONLY = sys.argv[2] if len(sys.argv) > 2 else None
SSO_LEGACY = """[profile p]
sso_start_url = https://example.invalid/start
sso_region = us-east-1
sso_account_id = 123456789012
sso_role_name = r
region = us-east-1
"""
SSO_SESSION = """[profile p]
sso_session = s
sso_account_id = 123456789012
sso_role_name = r
region = us-east-1
[sso-session s]
sso_start_url = https://example.invalid/start
sso_region = us-east-1
"""
LOGIN = """[profile p]
login_session = arn:aws:iam::123456789012:user/x
region = us-east-1
"""
WEBID = """[profile p]
role_arn = arn:aws:iam::123456789012:role/r
web_identity_token_file = {tok}
region = us-east-1
"""
LONG = "n" * 300
KINDS = ["loop", "f/x", LONG, "sock", "unreadable", "/proc/self/mem", "dirlink", "dlink/x",
         "adir/", "f/", "loop/x", "unreadable/x", "noexec/x", "./f/../f", "/dev/null/x"]
LEG_H = hashlib.sha1(b"https://example.invalid/start").hexdigest()
SES_H = hashlib.sha1(b"s").hexdigest()
LOG_H = hashlib.sha256(b"arn:aws:iam::123456789012:user/x").hexdigest()


def cases():
    for k in KINDS:
        nocaps = "unreadable" in k or "noexec" in k
        yield f"config={k}", None, {"AWS_CONFIG_FILE": k}, nocaps
        yield f"creds={k}", None, {"AWS_SHARED_CREDENTIALS_FILE": k, "AWS_PROFILE": None}, nocaps
        yield f"webid tok={k}", WEBID.format(tok=k), {}, nocaps
        yield f"webid env tok={k}", None, {"AWS_WEB_IDENTITY_TOKEN_FILE": k, "AWS_ROLE_ARN":
                                           "arn:aws:iam::123456789012:role/r", "AWS_PROFILE": None}, nocaps
    for kind in ["dir", "loop", "unreadable", "sock", "empty", "badjson"]:
        nocaps = kind == "unreadable"
        yield f"sso legacy cache={kind}", SSO_LEGACY, {"HOME": "h", "_CACHE": (f"h/.aws/sso/cache/{LEG_H}.json", kind)}, nocaps
        yield f"sso session cache={kind}", SSO_SESSION, {"HOME": "h", "_CACHE": (f"h/.aws/sso/cache/{SES_H}.json", kind)}, nocaps
        yield f"login cache={kind}", LOGIN, {"HOME": "h", "_CACHE": (f"h/.aws/login/cache/{LOG_H}.json", kind)}, nocaps
        yield f"login cachedir cache={kind}", LOGIN, {"HOME": "h", "AWS_LOGIN_CACHE_DIRECTORY": "c", "_CACHE": (f"c/{LOG_H}.json", kind)}, nocaps
    for home in ["/", ".", "..", "a/b/../../..", "/..", "~", "h/.", "-", b"h\xff", " h ", "h\\x",
                 "//", "/./", "../" + os.path.basename(S) + "/w/h", "noexec", "unreadable"]:
        for name, cfg in [("legacy", SSO_LEGACY), ("session", SSO_SESSION), ("login", LOGIN)]:
            yield f"{name} HOME={home!r}", cfg, {"HOME": home}, home in ("noexec",)
        yield f"default cfg HOME={home!r}", None, {"HOME": home, "AWS_CONFIG_FILE": None,
                                                    "AWS_SHARED_CREDENTIALS_FILE": None, "AWS_PROFILE": None}, home in ("noexec",)
    for kind in ["loop", "unreadable", "sock", "dir"]:
        yield f"home .aws/config={kind}", None, {"HOME": "hk", "_CACHE": ("hk/.aws/config", kind),
                                                  "AWS_CONFIG_FILE": None, "AWS_PROFILE": None}, kind == "unreadable"
        yield f"home .aws/credentials={kind}", None, {"HOME": "hk", "_CACHE": ("hk/.aws/credentials", kind),
                                                       "AWS_SHARED_CREDENTIALS_FILE": None, "AWS_PROFILE": None}, kind == "unreadable"
    yield "nonutf8 config", None, {"AWS_CONFIG_FILE": b"cf\xff"}, False
    yield "nonutf8 profile", SSO_LEGACY, {"AWS_PROFILE": b"p\xff"}, False
    yield "nonutf8 webid env", None, {"AWS_WEB_IDENTITY_TOKEN_FILE": b"t\xff", "AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/r", "AWS_PROFILE": None}, False
    yield "nonutf8 unrelated", SSO_LEGACY, {"XYZ": b"p\xff", "HOME": "h"}, False
    yield "login cachedir=file", LOGIN, {"HOME": "h", "AWS_LOGIN_CACHE_DIRECTORY": "f"}, False
    yield "login cachedir=long", LOGIN, {"HOME": "h", "AWS_LOGIN_CACHE_DIRECTORY": LONG}, False
    yield "login cachedir=loop", LOGIN, {"HOME": "h", "AWS_LOGIN_CACHE_DIRECTORY": "loop"}, False


def make(path, kind):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if kind == "dir": os.makedirs(path)
    elif kind == "loop": os.symlink(os.path.basename(path), path)
    elif kind == "unreadable":
        open(path, "w").write("{}"); os.chmod(path, 0)
    elif kind == "sock":
        cwd = os.getcwd(); os.chdir(os.path.dirname(path))
        s = socket.socket(socket.AF_UNIX); s.bind(os.path.basename(path)); s.close(); os.chdir(cwd)
    elif kind == "empty": open(path, "w").close()
    elif kind == "badjson": open(path, "w").write("{x")


def run(binary, cfg, env_over, nocaps, work, flog):
    subprocess.run(["chmod", "-R", "u+rwx", work], capture_output=True)
    shutil.rmtree(work, ignore_errors=True)
    for d in ["h", "c", "adir", "noexec"]:
        os.makedirs(f"{work}/{d}")
    open(f"{work}/f", "w").write("[default]\n")
    open(f"{work}/unreadable", "w").write("x"); os.chmod(f"{work}/unreadable", 0)
    os.chmod(f"{work}/noexec", 0o600)
    os.symlink("loop", f"{work}/loop"); os.symlink("adir", f"{work}/dirlink"); os.symlink("f", f"{work}/dlink")
    s = socket.socket(socket.AF_UNIX); s.bind(f"{work}/sock"); s.close()
    if cfg is not None:
        open(f"{work}/cfg", "w").write(cfg)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "AWS_PROFILE": "p", "AWS_CONFIG_FILE": "cfg",
           "AWS_SHARED_CREDENTIALS_FILE": "nocreds", "AWS_EC2_METADATA_DISABLED": "true",
           "AWS_ENDPOINT_URL": "http://127.0.0.1:1", "AWS_MAX_ATTEMPTS": "1", "HOME": "h",
           "RUST_ANYTHING_FALLBACK_LOG": flog}
    for k, v in env_over.items():
        if k == "_CACHE":
            make(f"{work}/{v[0]}", v[1]); continue
        if v is None: env.pop(k, None)
        else: env[k] = v
    envb = {k.encode(): (v if isinstance(v, bytes) else v.encode()) for k, v in env.items()}
    argv = [binary, "out", "dynamodb://us-east-1", "-t", "json"]
    if nocaps:
        argv = ["setpriv", "--bounding-set=-all", "--"] + argv
    p = subprocess.run(argv, cwd=work, env=envb, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    declined = os.path.exists(flog) and os.path.getsize(flog) > 0
    if os.path.exists(flog): os.remove(flog)
    return p.returncode, p.stdout, p.stderr, declined


res = {"identical": 0, "declined": 0, "mismatched": 0}
for name, cfg, env, nocaps in cases():
    if ONLY and ONLY not in name:
        continue
    work = f"{S}/w"; flog = f"{S}/fallback.log"
    g = run(GO, cfg, env, nocaps, work, flog); r = run(RUST, cfg, env, nocaps, work, flog)
    st = "declined" if r[3] else ("identical" if g[:3] == r[:3] else "mismatched")
    res[st] += 1
    print(f"{st:10} {name[:80]}  (exit {g[0]}) {(g[1]+g[2])[-160:]!r}", flush=True)
    if st == "mismatched":
        print("   GO  ", g[0], g[1][-400:], g[2][-400:]); print("   RUST", r[0], r[1][-400:], r[2][-400:])
subprocess.run(["chmod", "-R", "u+rwx", f"{S}/w"], capture_output=True)
print(json.dumps(res))
