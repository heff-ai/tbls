# mkdb.py <db> <ddl-file> [POSTGRESQL]: create a database, then apply each statement
# separately (reporting the ones the emulator rejects).
import json,sys,urllib.request
BASE="http://localhost:19020/v1/projects/test-project/instances/test-instance"
def req(method,url,body=None):
    r=urllib.request.Request(BASE+url,method=method,data=json.dumps(body).encode() if body is not None else None,headers={"content-type":"application/json"})
    try: return 200,json.loads(urllib.request.urlopen(r).read().decode() or "{}")
    except urllib.error.HTTPError as e: return e.code,e.read().decode()
db=sys.argv[1]; dialect=sys.argv[3] if len(sys.argv)>3 else None
body={"createStatement":("CREATE DATABASE \"%s\"" if dialect else "CREATE DATABASE `%s`")%db}
if dialect: body["databaseDialect"]=dialect
print(req("POST","/databases",body)[0])
for st in [s.strip() for s in open(sys.argv[2]).read().split(";\n") if s.strip()]:
    c,r=req("PATCH",f"/databases/{db}/ddl",{"statements":[st]})
    if c!=200: print("REJECTED:",st.splitlines()[0][:80],"->",str(r)[:200])
