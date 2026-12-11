#!/usr/bin/env python3
"""time.LoadLocation / Local through `tbls coverage --when` (expr-lang `timezone`, `date`, `now`):
ZONEINFO as a directory, a file, a symlink loop, an unreadable file, a good/corrupt/missing zip
and a directory named *.zip; TZ for Local (names, paths, POSIX rules, bad files). Go ./tbls vs
the Rust front door (stdout, stderr, exit code).
usage: zoneinfo_probe.py <scratch dir>  (needs setpriv)"""
import subprocess, os, itertools, sys
os.makedirs(sys.argv[1], exist_ok=True)
os.chdir(sys.argv[1])
os.makedirs("zi/Asia/Tokyo", exist_ok=True); os.makedirs("zi2", exist_ok=True)
open("zi2/Bad","w").write("garbage"); open("zf","w").write("x")
if not os.path.lexists("zloop"): os.symlink("zloop", "zloop")
import zipfile, shutil
with zipfile.ZipFile("good.zip","w") as z: z.write("/usr/share/zoneinfo/Asia/Tokyo","Asia/Tokyo"); z.writestr("Bad","garbage")
open("bad.zip","w").write("not a zip"); os.makedirs("zi.zip", exist_ok=True)
os.makedirs("zu", exist_ok=True); open("zu/Bad2","w").write("x"); os.chmod("zu/Bad2", 0)
res={"identical":0,"declined":0,"mismatched":0}
for z, tz, expr in itertools.product(["zi","zi2","zf","/nonexist","","zloop","zu", "zi2/", "zf/", "good.zip", "bad.zip", "nope.zip", "zi.zip"], ["Asia/Tokyo","Bad","Asia/Nope","Bad2", "Local", "UTC"], ['timezone("%s") != nil', 'date("2024-01-02 03:04", "2006-01-02 15:04", "%s").Unix() > 0']):
    outs=[]
    for b in ["/home/user/tbls/tbls","/home/user/tbls/rust/app/target/debug/tbls"]:
        env={"PATH":"/usr/bin:/bin","HOME":"/root","ZONEINFO":z,"RUST_ANYTHING_FALLBACK_LOG":os.path.abspath("fl")}
        argv=[b,"coverage","--when",expr % tz]
        if z=="zu": argv=["setpriv","--bounding-set=-all","--"]+argv
        p=subprocess.run(argv,env=env,capture_output=True)
        dec=os.path.exists("fl") and os.path.getsize("fl")>0
        if os.path.exists("fl"): os.remove("fl")
        outs.append((p.returncode,p.stdout,p.stderr,dec))
    g,r=outs
    st="declined" if r[3] else ("identical" if g[:3]==r[:3] else "mismatched")
    res[st]+=1
    if st!="identical": print(st, repr(z), tz, expr[:12], g[:3], r[:3])
exprs=['int(date("2024-07-02 03:04", "2006-01-02 15:04").Format("-0700 MST|")) > 0', 'int(now().Location().String()) > 0', 'int(date("2024-07-02 03:04:05").String()) > 0']
for tz, expr in itertools.product([None, "", ":", "Asia/Tokyo", ":Asia/Tokyo", "/usr/share/zoneinfo/Asia/Tokyo", "zi2/Bad", os.path.abspath("zi2/Bad"), "Bad", "UTC", "JST-9", "EST5EDT,M3.2.0,M11.1.0", "<+05>-5", "/nonexist", "zi", os.path.abspath("zi"), "Asia/Tokyo/", "../etc/localtime", "posixrules"], exprs):
    outs=[]
    for b in ["/home/user/tbls/tbls","/home/user/tbls/rust/app/target/debug/tbls"]:
        env={"PATH":"/usr/bin:/bin","HOME":"/root","RUST_ANYTHING_FALLBACK_LOG":os.path.abspath("fl")}
        if tz is not None: env["TZ"]=tz
        p=subprocess.run([b,"coverage","--when",expr],env=env,capture_output=True)
        dec=os.path.exists("fl") and os.path.getsize("fl")>0
        if os.path.exists("fl"): os.remove("fl")
        outs.append((p.returncode,p.stdout,p.stderr,dec))
    g,r=outs
    st="declined" if r[3] else ("identical" if g[:3]==r[:3] else "mismatched")
    res[st]+=1
    if st!="identical": print(st, repr(tz), expr[:20], g[:3], r[:3])

print(res)
