# Records Go's errors for credential/validation paths that fail before any network use.
import json,subprocess,sys
GO="/tmp/claude-0/s/471792556918/scratchpad/probes/drivers-spanner-rs/analyze"
cases=[
 ("missing-file",{"GOOGLE_APPLICATION_CREDENTIALS":"/nonexistent/x.json"},["spanner://p/i/d"]),
 ("dsn-creds",{},["spanner://p/i/d?creds=/nonexistent/y.json","spanner://p/i/d?credentials=/no/z.json","spanner://p/i/d?google_application_credentials=/no/w.json"]),
 ("dsn-creds-over-env",{"GOOGLE_APPLICATION_CREDENTIALS":"/tmp"},["spanner://p/i/d?creds=/nonexistent/q.json"]),
 ("gacjson-authorized-user",{"GOOGLE_APPLICATION_CREDENTIALS_JSON":'{"type":"authorized_user"}'},["spanner://p/i/d"]),
 ("gacjson-garbage",{"GOOGLE_APPLICATION_CREDENTIALS_JSON":"nope"},["spanner://p/i/d"]),
 ("gacjson-empty-sa",{"GOOGLE_APPLICATION_CREDENTIALS_JSON":'{"type":"service_account"}'},["spanner://p/i/d"]),
 ("gacjson-invalid-db",{"GOOGLE_APPLICATION_CREDENTIALS_JSON":"nope"},["spanner://p/i/","spanner:///i/d"]),
 ("gacjson-ignored-when-gac",{"GOOGLE_APPLICATION_CREDENTIALS":"/nonexistent/x.json","GOOGLE_APPLICATION_CREDENTIALS_JSON":"nope"},["spanner://p/i/d"]),
 ("missing-file-invalid-db",{"GOOGLE_APPLICATION_CREDENTIALS":"/nonexistent/x.json"},["spanner://p/i/","spanner://p//d"]),
 ("imp-bad-lifetime",{"GOOGLE_IMPERSONATE_SERVICE_ACCOUNT":"sa@p.iam.gserviceaccount.com","GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME":"xyz"},["spanner://p/i/d","spanner://p/i/"]),
 ("imp-too-long",{"GOOGLE_IMPERSONATE_SERVICE_ACCOUNT":"sa@p.iam.gserviceaccount.com","GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME":"13h"},["spanner://p/i/d"]),
 ("empty-file",{"GOOGLE_APPLICATION_CREDENTIALS":"/dev/null"},["spanner://p/i/d"]),
 ("dir",{"GOOGLE_APPLICATION_CREDENTIALS":"/tmp"},["spanner://p/i/d"]),
 ("emulator-invalid-db",{"SPANNER_EMULATOR_HOST":"localhost:1"},["spanner://p/i/","spanner://p/i/d/"]),
]
out=[]
for name,env,dsns in cases:
    e={"PATH":"/usr/bin:/bin","HOME":"/nonexistent-home"}; e.update(env)
    p=subprocess.run([GO]+dsns,capture_output=True,text=True,env=e,timeout=120)
    for r in json.loads(p.stdout):
        out.append({"name":name,"env":env,"dsn":r["dsn"],"error":r["error"]})
json.dump(out,open(sys.argv[1],"w"),indent=1)
for o in out: print(o["name"],"|",o["error"][:150])
