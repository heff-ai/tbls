#!/usr/bin/env python3
"""Go ./tbls vs the Rust front door for the awscore path changes (filepath.Join of home paths,
PathError via gosys, NUL paths). usage: paths_probe.py <scratch dir>  (Go ./tbls and rust/app/target/debug/tbls built)"""
import os, subprocess, sys, shutil, json
ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls"; RUST = f"{ROOT}/rust/app/target/debug/tbls"
S = sys.argv[1]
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
def cases():
    for home in ["h", "h/", "h//", "./h", "h/./x/..", "h/../h", "/nonexistent//a/"]:
        for name, cfg in [("legacy", SSO_LEGACY), ("session", SSO_SESSION), ("login", LOGIN)]:
            yield f"{name} HOME={home}", cfg, {"HOME": home}
    for d in ["c//", "c/./", "c/../c/"]:
        yield f"login dir={d}", LOGIN, {"HOME": "h", "AWS_LOGIN_CACHE_DIRECTORY": d}
    yield "home unset legacy", SSO_LEGACY, {"HOME": None}
    yield "home empty legacy", SSO_LEGACY, {"HOME": ""}
    for tok in ["missing", "adir", "a\x00b", "adir/x"]:
        yield f"webid tok={tok!r}", WEBID.format(tok=tok), {"HOME": "h"}
    yield "config is dir", None, {"HOME": "h", "AWS_CONFIG_FILE": "adir"}
    yield "creds is dir", None, {"HOME": "h", "AWS_SHARED_CREDENTIALS_FILE": "adir", "AWS_PROFILE": None}
    yield "creds unreadable", None, {"HOME": "h", "AWS_SHARED_CREDENTIALS_FILE": "unreadable", "AWS_PROFILE": None}
    yield "home .aws/config dir", None, {"HOME": "hd", "AWS_CONFIG_FILE": None, "AWS_PROFILE": None}
def run(binary, cfg, env_over, work, flog):
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(f"{work}/h"); os.makedirs(f"{work}/c"); os.makedirs(f"{work}/adir")
    os.makedirs(f"{work}/hd/.aws/config")
    with open(f"{work}/unreadable", "w") as f: f.write("x")
    os.chmod(f"{work}/unreadable", 0)
    if cfg is not None:
        with open(f"{work}/cfg", "w") as f: f.write(cfg)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "AWS_PROFILE": "p", "AWS_CONFIG_FILE": "cfg",
           "AWS_SHARED_CREDENTIALS_FILE": "nocreds", "AWS_EC2_METADATA_DISABLED": "true",
           "AWS_ENDPOINT_URL": "http://127.0.0.1:1", "AWS_MAX_ATTEMPTS": "1",
           "RUST_ANYTHING_FALLBACK_LOG": flog}
    for k, v in env_over.items():
        if v is None: env.pop(k, None)
        else: env[k] = v
    p = subprocess.run([binary, "out", "dynamodb://us-east-1", "-t", "json"], cwd=work, env=env,
                       capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    declined = os.path.exists(flog) and os.path.getsize(flog) > 0
    if os.path.exists(flog): os.remove(flog)
    os.chmod(f"{work}/unreadable", 0o600)
    return p.returncode, p.stdout, p.stderr, declined
res = {"identical": 0, "declined": 0, "mismatched": 0}
for name, cfg, env in cases():
    if any("\x00" in v for v in env.values() if v):
        continue
    work = f"{S}/w"; flog = f"{S}/fallback.log"
    g = run(GO, cfg, env, work, flog); r = run(RUST, cfg, env, work, flog)
    st = "declined" if r[3] else ("identical" if g[:3] == r[:3] else "mismatched")
    res[st] += 1
    print(f"{st:10} {name}  (exit {g[0]}) {g[1][-200:]!r}")
    if st == "mismatched":
        print("   GO  ", g[1][-400:]); print("   RUST", r[1][-400:])
print(json.dumps(res))
