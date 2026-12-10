import json,base64,urllib.request,sys
def v(n):
    o=b""
    while n>=0x80: o+=bytes([(n&0x7f)|0x80]); n>>=7
    return o+bytes([n])
def f(num,b): return v(num<<3|2)+v(len(b))+b
def i(num,n): return v(num<<3)+v(n)
s=lambda x:x.encode()
field=f(1,s("title"))+i(3,1)+i(4,1)+i(5,9)
book=f(1,s("Book"))+f(2,field)
ev=f(1,s("GENRE_UNSPECIFIED"))+i(2,0)
ev2=f(1,s("FICTION"))+i(2,1)
genre=f(1,s("Genre"))+f(2,ev)+f(2,ev2)
fdp=f(1,s("examples.proto"))+f(2,s("examples"))+f(4,book)+f(5,genre)+f(12,s("proto3"))
fds=f(1,fdp)
db=sys.argv[1]
stmts=[x.strip() for x in open(sys.argv[2]).read().split(";\n") if x.strip()]
body={"statements":stmts,"protoDescriptors":base64.b64encode(fds).decode()}
r=urllib.request.Request(f"http://localhost:19020/v1/projects/test-project/instances/test-instance/databases/{db}/ddl",method="PATCH",data=json.dumps(body).encode(),headers={"content-type":"application/json"})
try: print(urllib.request.urlopen(r).read()[:200])
except urllib.error.HTTPError as e: print(e.read()[:500])
