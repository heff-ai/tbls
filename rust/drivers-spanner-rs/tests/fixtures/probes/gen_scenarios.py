# Generates scenarios.json for cmd/fakespanner and the Rust replay tests.
import json,base64,struct
def v(n):
    o=b""
    while n>=0x80: o+=bytes([(n&0x7f)|0x80]); n>>=7
    return o+bytes([n])
def ld(num,b): return v(num<<3|2)+v(len(b))+b
def vi(num,n): return v(num<<3)+v(n)
STRING,BOOL,INT64,ARRAY=6,1,2,8
def typ(code,elem=None):
    b=vi(1,code)
    if elem is not None: b+=ld(2,typ(elem))
    return b
def field(name,t=None):
    b=ld(1,name.encode())
    if t is not None: b+=ld(2,t)
    return b
def meta(fields,rowtype=True):
    if not rowtype: return b""
    return ld(1,b"".join(ld(1,f) for f in fields))
def val(x):
    if x is None: return vi(1,0)
    if isinstance(x,bool): return vi(4,1 if x else 0)
    if isinstance(x,str): return ld(3,x.encode())
    if isinstance(x,float): return v(2<<3|1)+struct.pack("<d",x)
    if isinstance(x,list): return ld(6,b"".join(ld(1,val(e)) for e in x))
    if isinstance(x,tuple) and x[0]=="unset": return b""
    raise Exception(x)
def prs(values=(),fields=None,chunked=False,token=None,last=False,rowtype=True):
    b=b""
    if fields is not None: b+=ld(1,meta(fields,rowtype))
    for x in values: b+=ld(2,val(x))
    if chunked: b+=vi(3,1)
    if token is not None: b+=ld(4,token)
    if last: b+=vi(9,1)
    return base64.b64encode(b).decode()
S=lambda n: field(n,typ(STRING))
B=lambda n: field(n,typ(BOOL))
F={
 "tables":[S("TABLE_NAME"),S("PARENT_TABLE_NAME"),S("ON_DELETE_ACTION")],
 "columns":[S("TABLE_NAME"),S("COLUMN_NAME"),S("IS_NULLABLE"),S("SPANNER_TYPE")],
 "options":[S("TABLE_NAME"),S("COLUMN_NAME"),S("OPTION_NAME"),S("OPTION_VALUE")],
 "indexes":[S("TABLE_NAME"),S("INDEX_NAME"),S("INDEX_TYPE"),S("columns"),S("storing_columns"),S("PARENT_TABLE_NAME"),B("IS_UNIQUE"),B("IS_NULL_FILTERED"),S("INDEX_STATE")],
 "fks":[S("TABLE_NAME"),S("CONSTRAINT_NAME"),S("columns"),S("REFERENCED_TABLE_NAME"),S("referenced_columns"),S("DELETE_RULE")],
}
def ok(q,rows,**kw):
    vals=[x for r in rows for x in r]
    return {"messages":[prs(vals,F[q])],"code":0,"message":""}
def err(code,msg,details=None):
    d={"code":code,"message":msg}
    if details: d["details"]=details
    return d
def retryinfo(secs,nanos=0):
    dur=b""
    if secs: dur+=vi(1,secs)
    if nanos: dur+=vi(2,nanos)
    return [{"type_url":"type.googleapis.com/google.rpc.RetryInfo","value":base64.b64encode(ld(1,dur)).decode()}]
# a small valid schema
T=[["A",None,None],["B","A","CASCADE"],["C",None,None]]
C=[["A","id","NO","INT64"],["A","name","YES","STRING(MAX)"],["B","id","NO","INT64"],["B","bid","NO","INT64"],["B","ts","YES","TIMESTAMP"],["C","id","NO","INT64"],["C","aid","YES","INT64"]]
O=[["B","ts","allow_commit_timestamp","TRUE"],["Z","q","x","y"],["B","nope","a","b"]]
I=[["A","PRIMARY_KEY","PRIMARY_KEY","id","",None,True,False,None],
   ["A","IdxName","INDEX","name","id",None,False,True,"READ_WRITE"],
   ["B","PRIMARY_KEY","PRIMARY_KEY","id, bid","",None,True,False,None],
   ["B","IdxTs","INDEX","id, ts","","A",True,True,"READ_WRITE"],
   ["C","PRIMARY_KEY","PRIMARY_KEY","id","",None,True,False,None],
   ["C","IdxEmpty","INDEX","","",None,False,False,None],
   ["C","Other","SEARCH","aid","",None,False,False,None],
   ["Zz","PRIMARY_KEY","PRIMARY_KEY","q","",None,True,False,None]]
K=[["C","FK_CA","aid","A","id","NO ACTION"],["C","FK_C2","aid","A","id","CASCADE"],["C","FK_C3","aid","A","id",""],["Q","FK_Q","x","A","id","NO ACTION"],["C","FK_X","aid","Missing","id","NO ACTION"]]
default={q:[ok(q,[])] for q in F}
good={"tables":[ok("tables",T)],"columns":[ok("columns",C)],"options":[ok("options",O)],"indexes":[ok("indexes",I)],"fks":[ok("fks",K)]}
sc={"_default":{"queries":default}}
def add(name,cs=None,**queries):
    q=dict(good); q.update(queries)
    sc[name]={"create_session":cs or [],"queries":q}
add("good")
add("emptyok",tables=[ok("tables",[])],columns=[ok("columns",[])],options=[ok("options",[])],indexes=[ok("indexes",[])],fks=[ok("fks",[])])
# CreateSession outcomes
add("cs-notfound",[err(5,"Database not found: projects/p/instances/i/databases/cs-notfound")])
add("cs-perm",[err(7,'Caller is missing IAM permission spanner.sessions.create on resource "x".\nline2 é %25 \t\\')])
add("cs-unauth",[err(16,"Request had invalid authentication credentials.")])
add("cs-unknown",[err(2,"boom")])
add("cs-code99",[err(99,"strange")])
add("cs-internal",[err(13,"internal")])
add("cs-deadline",[err(4,"Deadline Exceeded")])
add("cs-canceled",[err(1,"canceled by server")])
add("cs-unavail-then-ok",[err(14,"try again"),{"code":0,"message":""}])
add("cs-unavail-twice-then-notfound",[err(14,"try again"),err(8,"quota"),err(5,"gone")])
add("cs-resexh-then-ok",[err(8,"quota"),{"code":0,"message":""}])
add("cs-unavail-forever",[err(14,"down")])
# query errors at each position (request id channel/ordinal)
for q in F:
    add("q-err-"+q, **{q:[err(3,"bad "+q)]})
add("q-unknown",tables=[err(2,"unknown in query")])
add("q-deadline",columns=[err(4,"server deadline")])
add("q-canceled",columns=[err(1,"server canceled")])
add("q-code42",columns=[err(42,"odd")])
add("q-resexh-nodelay",tables=[err(8,"quota")])
add("q-resexh-zerodelay",tables=[err(8,"quota",retryinfo(0))])
add("q-resexh-delay",tables=[err(8,"quota",retryinfo(0,1000000)),ok("tables",T)])
add("q-unavail-then-ok",tables=[err(14,"blip"),ok("tables",T)])
add("q-internal-plain",tables=[err(13,"internal error")])
add("q-internal-rst",tables=[err(13,"stream terminated by RST_STREAM with error code: PROTOCOL_ERROR"),ok("tables",T)])
add("q-perm-msg",tables=[err(7,"no \"access\"\r\n\x01")])
# decode errors
add("q-null-string",columns=[ok("columns",[["A","id","NO",None]])])
add("q-null-bool",indexes=[ok("indexes",[["A","PRIMARY_KEY","PRIMARY_KEY","id","",None,None,False,None]])])
add("q-bool-as-string",indexes=[{"messages":[prs(["A","X","INDEX","id","",None,"YES",False,None],[S("a"),S("b"),S("c"),S("d"),S("e"),S("f"),S("g"),B("h"),S("i")])],"code":0,"message":""}])
add("q-array-type",tables=[{"messages":[prs([["A"],None,None],[field("TABLE_NAME",typ(ARRAY,STRING)),S("P"),S("O")])],"code":0,"message":""}])
add("q-int-type",columns=[{"messages":[prs(["A","id","NO","x"],[S("a"),S("b"),S("c"),field("d",typ(INT64))])],"code":0,"message":""}])
add("q-unknown-type",columns=[{"messages":[prs(["A","id","NO","x"],[S("a"),S("b"),S("c"),field("d",typ(77))])],"code":0,"message":""}])
add("q-nil-type",columns=[{"messages":[prs(["A","id","NO","x"],[S("a"),S("b"),S("c"),field("d")])],"code":0,"message":""}])
add("q-colcount",tables=[{"messages":[prs(["A",None],[S("a"),S("b")])],"code":0,"message":""}])
add("q-wrong-kind",columns=[{"messages":[prs(["A","id","NO",True],F["columns"])],"code":0,"message":""}])
# chunking
add("q-chunked",tables=[{"messages":[prs(["Al"],F["tables"],chunked=True),prs(["pha",None,None,"B","Al"],chunked=True),prs(["pha","CASC"],chunked=True),prs(["ADE"])],"code":0,"message":""}],
    columns=[{"messages":[prs(["Alpha","x","N"],F["columns"],chunked=True),prs(["O","IN"],chunked=True),prs(["T64","B","y","YES","STRING(MAX)"])],"code":0,"message":""}],
    indexes=[ok("indexes",[])],fks=[ok("fks",[])])
add("q-chunked-list",tables=[{"messages":[prs([["a","b"]],[field("TABLE_NAME",typ(ARRAY,STRING)),S("P"),S("O")],chunked=True),prs([["c",["x"]],None,None])],"code":0,"message":""}])
add("q-chunked-nested",tables=[{"messages":[prs([[["a"]]],[field("TABLE_NAME",typ(ARRAY,ARRAY)),S("P"),S("O")],chunked=True),prs([[["b"],"c"],None,None])],"code":0,"message":""}])
add("q-chunked-emptylists",tables=[{"messages":[prs([[]],[field("TABLE_NAME",typ(ARRAY,STRING)),S("P"),S("O")],chunked=True),prs([[],None,None])],"code":0,"message":""}])
add("q-merge-incompatible",tables=[{"messages":[prs(["A"],F["tables"],chunked=True),prs([True,None,None])],"code":0,"message":""}])
add("q-merge-list-incompatible",tables=[{"messages":[prs([["A"]],F["tables"],chunked=True),prs(["x",None,None])],"code":0,"message":""}])
add("q-merge-inner-incompatible",tables=[{"messages":[prs([["A"]],F["tables"],chunked=True),prs([[True],None,None])],"code":0,"message":""}])
add("q-merge-unsupported",tables=[{"messages":[prs([True],F["tables"],chunked=True),prs([False,None,None])],"code":0,"message":""}])
add("q-merge-null",tables=[{"messages":[prs([None],F["tables"],chunked=True),prs(["x",None,None])],"code":0,"message":""}])
add("q-merge-unset",tables=[{"messages":[prs([("unset",)],F["tables"],chunked=True),prs(["x",None,None])],"code":0,"message":""}])
add("q-early-end",tables=[{"messages":[prs(["A",None],F["tables"])],"code":0,"message":""}])
add("q-early-end-chunked",tables=[{"messages":[prs(["A",None,"x"],F["tables"],chunked=True)],"code":0,"message":""}])
add("q-no-metadata",tables=[{"messages":[prs(["A",None,None])],"code":0,"message":""}])
add("q-late-metadata",tables=[{"messages":[prs([]),prs(["A",None,None],F["tables"])],"code":0,"message":""}])
add("q-empty-rowtype",tables=[{"messages":[prs([],[]),prs(["A",None,None],F["tables"])],"code":0,"message":""}])
# resume tokens and errors mid-stream
add("q-tokens",tables=[{"messages":[prs(["A",None,None],F["tables"],token=b"t1"),prs(["B","A","CASCADE"],token=b"t1"),prs(["C",None,None],token=b"t2"),prs([])],"code":0,"message":""}])
add("q-last-flag",tables=[{"messages":[prs(["A",None,None],F["tables"],last=True),prs(["B",None,None])],"code":0,"message":""}])
add("q-decode-before-token",tables=[{"messages":[prs(["A",None,None],F["tables"]),prs(["B",None,None],token=b"t1")],"code":0,"message":""}],
    columns=[{"messages":[prs(["A","id","NO",None],F["columns"],token=b"tok"),prs(["A","x","NO","INT64"])],"code":3,"message":"after token"}])
add("q-decode-no-token",columns=[{"messages":[prs(["A","id","NO",None],F["columns"]),prs(["A","x","NO","INT64"])],"code":3,"message":"no token"}])
add("q-unavail-after-rows",columns=[{"messages":[prs(["A","id","NO","INT64"],F["columns"])],"code":14,"message":"midway"},ok("columns",C)])
add("q-unavail-after-token",columns=[{"messages":[prs(["A","id","NO","INT64"],F["columns"],token=b"r1")],"code":14,"message":"midway"},{"messages":[prs(["A","name","YES","STRING(MAX)"],F["columns"])],"code":0,"message":""}])
# Analyze-level errors
add("a-missing-parent",tables=[ok("tables",[["A","Nope","CASCADE"]])],columns=[ok("columns",[])],options=[ok("options",[])],indexes=[ok("indexes",[])],fks=[ok("fks",[])])
add("a-missing-pk-col",tables=[ok("tables",[["A",None,None],["B","A","NO ACTION"]])],columns=[ok("columns",[["A","id","NO","INT64"],["B","id","NO","INT64"]])],options=[ok("options",[])],
    indexes=[ok("indexes",[["A","PRIMARY_KEY","PRIMARY_KEY","id","",None,True,False,None],["B","PRIMARY_KEY","PRIMARY_KEY","id, ghost","",None,True,False,None]])],fks=[ok("fks",[])])
add("a-missing-parent-pk-col",tables=[ok("tables",[["A",None,None],["B","A","NO ACTION"]])],columns=[ok("columns",[["A","id","NO","INT64"],["B","id","NO","INT64"]])],options=[ok("options",[])],
    indexes=[ok("indexes",[["A","PRIMARY_KEY","PRIMARY_KEY","id, ghost","",None,True,False,None],["B","PRIMARY_KEY","PRIMARY_KEY","id","",None,True,False,None]])],fks=[ok("fks",[])])
add("a-fk-missing-col",fks=[ok("fks",[["C","FK","aid, nope","A","id","NO ACTION"]])])
add("a-fk-missing-refcol",fks=[ok("fks",[["C","FK","aid","A","nope","NO ACTION"]])])
add("a-dup-tables",tables=[ok("tables",[["A",None,None],["A",None,None],["B","A","CASCADE"]])])
add("a-empty-names",tables=[ok("tables",[[None,None,None],["",None,None],["x","",""]])],columns=[ok("columns",[["","c","NO","INT64"]])])
add("a-two-pks",indexes=[ok("indexes",[["A","PRIMARY_KEY","PRIMARY_KEY","id","",None,True,False,None],["A","PRIMARY_KEY","PRIMARY_KEY","name","",None,True,False,None],["B","PRIMARY_KEY","PRIMARY_KEY","id","",None,True,False,None]])])
add("a-latin1",tables=[ok("tables",[["Tablé",None,None]])],columns=[ok("columns",[["Tablé","naïve","NO","STRING(MAX)"]])])
add("a-unicode",tables=[ok("tables",[["表",None,None]])],columns=[ok("columns",[["表","列","NO","STRING(MAX)"]])])
add("a-unicode-msg",tables=[err(3,"bad 表")])
add("a-latin1-msg",tables=[err(3,"bad é ­\u0085")])
# request-id ordinals after multi-message streams (one per result still queued at the end)
add("q-ordinal-multi",tables=[{"messages":[prs(["A",None,None],F["tables"]),prs(["B","A","CASCADE"]),prs(["C",None,None])],"code":0,"message":""}],columns=[err(3,"after three")])
add("q-ordinal-tokens",tables=[{"messages":[prs(["A",None,None],F["tables"],token=b"t1"),prs(["B","A","CASCADE"],token=b"t2"),prs(["C",None,None])],"code":0,"message":""}],columns=[err(3,"after tokens")])
add("q-ordinal-token-last",tables=[{"messages":[prs(["A",None,None],F["tables"],token=b"t1"),prs(["B","A","CASCADE"],token=b"t2")],"code":0,"message":""}],columns=[err(3,"after token end")])
add("q-ordinal-lastflag",tables=[{"messages":[prs(["A",None,None],F["tables"],token=b"t1"),prs(["B","A","CASCADE"],last=True)],"code":0,"message":""}],columns=[err(3,"after last flag")])
add("q-ordinal-empty",tables=[{"messages":[],"code":0,"message":""}],columns=[err(3,"after empty stream")])
add("q-ordinal-retry",tables=[{"messages":[prs(["A",None,None],F["tables"],token=b"t1")],"code":14,"message":"blip"},{"messages":[prs(["B","A","CASCADE"],F["tables"])],"code":0,"message":""}],columns=[err(3,"after retry")])
json.dump(sc,open("scenarios.json","w"),indent=1,sort_keys=True)
print(len(sc)-1)
