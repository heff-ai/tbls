//! Replays every end-to-end scenario (`tests/fixtures/cases`, made by
//! `tests/probes/gen_cases.py` / `gen_samples.py`) against an in-process copy of the scripted
//! fake BigQuery server and compares with what the Go tbls binary printed and sent
//! (`tests/fixtures/go`, recorded through `tests/probes/fakebq.go.txt` + `e2e.py`): stdout
//! (schema JSON, docs and their file list, or the error text), the exit status, every
//! BigQuery API request (method, URI, headers) in order, and the OAuth token requests.
//!
//! Differences from the recording run, normalized here: the API is served over plain HTTP on
//! 127.0.0.1 (Go's run went through an HTTPS MITM proxy to `bigquery.googleapis.com`), so
//! the endpoint prefix in error texts is mapped back; the token endpoint is answered by an
//! in-memory `gcpauth::Transport`; retries do not sleep. The scratch run of the same cases
//! (both real binaries through the MITM proxy, with TLS) matched with no normalization.
//!
//! ADR-019: Go's API requests carry `X-Goog-Api-Client: gl-go/<go version> gccl/<version>`
//! (client usage metrics); the port does not send it. Only that header is removed from Go's
//! recorded requests ([`adr019_go_headers`]); the port's requests are compared as sent.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

#[derive(Default)]
struct Shared {
    routes: Vec<Value>,
    used: Vec<usize>,
    echo: bool,
    reqs: Vec<Value>,
}

fn status_text(code: u64) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        418 => "I'm a teapot",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

fn canonical(k: &str) -> String {
    let mut up = true;
    k.chars()
        .map(|c| {
            let o = if up {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            up = c == '-';
            o
        })
        .collect()
}

/// Go's `json.Marshal` of the fake server's default 404 body (keys sorted, HTML escaped).
fn not_found_body(uri: &str) -> String {
    let msg = format!("Not found: URI {uri}");
    let mut m = String::new();
    drivers_bq_rs::gojson::append_string(&mut m, &msg);
    format!(
        "{{\"error\":{{\"code\":404,\"errors\":[{{\"domain\":\"global\",\"message\":{m},\"reason\":\"notFound\"}}],\"message\":{m},\"status\":\"NOT_FOUND\"}}}}"
    )
}

fn respond(mut s: TcpStream, status: u64, headers: &[(String, String)], body: &str) {
    let mut out = format!("HTTP/1.1 {status} {}\r\n", status_text(status));
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if status != 204 && status != 304 {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    if status != 204 && status != 304 {
        out.push_str(body);
    }
    let _ = s.write_all(out.as_bytes());
}

fn serve_conn(s: TcpStream, sh: Arc<Mutex<Shared>>) {
    let mut r = BufReader::new(s.try_clone().unwrap());
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let uri = parts.next().unwrap_or("").to_string();
        let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        loop {
            let mut h = String::new();
            r.read_line(&mut h).unwrap();
            let h = h.trim_end_matches(['\r', '\n']);
            if h.is_empty() {
                break;
            }
            let (k, v) = h.split_once(':').unwrap();
            let k = canonical(k.trim());
            if k != "Host" {
                headers.entry(k).or_default().push(v.trim().to_string());
            }
        }
        let route = {
            let mut g = sh.lock().unwrap();
            g.reqs
                .push(json!({"method": method, "uri": uri, "headers": headers}));
            let mut idx = None;
            for (i, rt) in g.routes.iter().enumerate() {
                let m = rt["method"].as_str().unwrap_or("GET");
                let times = rt["times"].as_u64().unwrap_or(0) as usize;
                if m == method
                    && rt["uri"].as_str() == Some(uri.as_str())
                    && (times == 0 || g.used[i] < times)
                {
                    idx = Some(i);
                    break;
                }
            }
            if let Some(i) = idx {
                g.used[i] += 1;
            }
            (idx.map(|i| g.routes[i].clone()), g.echo)
        };
        let w = s.try_clone().unwrap();
        match route {
            (Some(rt), _) => {
                let status = rt["status"].as_u64().filter(|&c| c != 0).unwrap_or(200);
                let body = rt["body"].as_str().unwrap_or("");
                match rt["action"].as_str().unwrap_or("") {
                    "close" => return,
                    "truncate" => {
                        let mut w = w;
                        let _ = write!(
                            w,
                            "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            status_text(status),
                            body.len() + 10
                        );
                        return;
                    }
                    _ => {}
                }
                let mut hs: Vec<(String, String)> = Vec::new();
                if let Some(o) = rt["headers"].as_object() {
                    for (k, v) in o {
                        hs.push((k.clone(), v.as_str().unwrap_or("").to_string()));
                    }
                }
                if !hs.iter().any(|(k, _)| k == "Content-Type") {
                    hs.push((
                        "Content-Type".into(),
                        "application/json; charset=UTF-8".into(),
                    ));
                }
                respond(w, status, &hs, body);
            }
            (None, true) if method == "GET" && uri.contains("/tables/") => {
                // fakebq's echoTables: id from the decoded path, one column named after the URI.
                let path = uri.split('?').next().unwrap_or("");
                let path = gohttp::url::path_unescape(path).unwrap_or_default();
                let (pre, t) = path.split_once("/tables/").unwrap();
                let pre: Vec<&str> = pre.split('/').collect();
                let ds = pre[pre.len() - 1];
                let proj = if pre.len() >= 3 {
                    pre[pre.len() - 3]
                } else {
                    ""
                };
                let mut id = String::new();
                drivers_bq_rs::gojson::append_string(&mut id, &format!("{proj}:{ds}.{t}"));
                let mut name = String::new();
                drivers_bq_rs::gojson::append_string(&mut name, &uri);
                let body = format!(
                    "{{\"id\":{id},\"schema\":{{\"fields\":[{{\"name\":{name},\"type\":\"STRING\"}}]}},\"type\":\"TABLE\"}}"
                );
                respond(
                    w,
                    200,
                    &[(
                        "Content-Type".into(),
                        "application/json; charset=UTF-8".into(),
                    )],
                    &body,
                );
            }
            (None, _) => respond(
                w,
                404,
                &[(
                    "Content-Type".into(),
                    "application/json; charset=UTF-8".into(),
                )],
                &not_found_body(&uri),
            ),
        }
    }
}

/// The OAuth token endpoint (fakebq answers it behind the MITM proxy in the Go run).
struct TokenTransport {
    token: Option<(u16, String)>,
    reqs: Mutex<Vec<Value>>,
}

impl gcpauth::Transport for TokenTransport {
    fn round_trip(&self, req: &gcpauth::Request) -> Result<gcpauth::Response, gcpauth::HttpError> {
        self.reqs.lock().unwrap().push(json!({
            "method": req.method, "url": req.url,
            "body": String::from_utf8_lossy(req.body.as_deref().unwrap_or_default()),
        }));
        if req.url != "https://oauth2.googleapis.com/token" {
            return Err(gcpauth::HttpError::Unsupported(format!(
                "unexpected {}",
                req.url
            )));
        }
        let (code, body) = self.token.clone().unwrap_or((
            200,
            r#"{"access_token":"fake-access-token","expires_in":3599,"scope":"https://www.googleapis.com/auth/bigquery","token_type":"Bearer"}"#.to_string(),
        ));
        Ok(gcpauth::Response {
            status_code: code,
            status: format!("{code} {}", status_text(u64::from(code))),
            headers: vec![(
                "Content-Type".into(),
                "application/json; charset=utf-8".into(),
            )],
            body: body.into_bytes(),
        })
    }

    fn lookup_host(&self, _host: &str) -> Result<Vec<String>, gcpauth::http::LookupFailed> {
        Err(gcpauth::http::LookupFailed)
    }
}

struct Run {
    stdout: String,
    code: i32,
    api_reqs: Vec<Value>,
    token_reqs: Vec<Value>,
    docs: BTreeMap<String, String>,
    unsupported: Option<String>,
}

fn run_case(case: &Value) -> Run {
    let work = std::env::temp_dir().join(format!(
        "bqreplay-{}-{}",
        case["name"].as_str().unwrap(),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("home")).unwrap();
    std::fs::create_dir_all(work.join("cwd")).unwrap();
    let w = work.to_str().unwrap().to_string();
    let sub = |s: &str| s.replace("{{W}}", &w);
    if let Some(files) = case["files"].as_object() {
        for (name, content) in files {
            let p = work.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, sub(content.as_str().unwrap())).unwrap();
        }
    }
    let scen = &case["scenario"];
    let routes: Vec<Value> = scen["routes"].as_array().cloned().unwrap_or_default();
    let sh = Arc::new(Mutex::new(Shared {
        used: vec![0; routes.len()],
        routes,
        echo: scen["echoTables"].as_bool().unwrap_or(false),
        reqs: Vec::new(),
    }));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    {
        let sh = sh.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let sh = sh.clone();
                std::thread::spawn(move || serve_conn(s, sh));
            }
        });
    }
    let token = scen.get("token").filter(|t| !t.is_null()).map(|t| {
        (
            t["status"].as_u64().unwrap_or(200) as u16,
            t["body"].as_str().unwrap_or("").to_string(),
        )
    });
    let tt = Arc::new(TokenTransport {
        token,
        reqs: Mutex::new(Vec::new()),
    });

    let args: Vec<String> = case["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| sub(a.as_str().unwrap()))
        .collect();
    let mut cfg = String::new();
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "-c" {
            cfg = it.next().unwrap().clone();
        } else {
            pos.push(a.clone());
        }
    }
    let doc_dir = format!("{w}/cwd/{}", pos.get(2).cloned().unwrap_or_default());
    let mut env: Vec<(String, String)> = vec![("HOME".into(), format!("{w}/home"))];
    if let Some(e) = case["env"].as_object() {
        for (k, v) in e {
            env.push((k.clone(), sub(v.as_str().unwrap())));
        }
    }
    let ud = env
        .iter()
        .rev()
        .find(|(k, _)| k == "GOOGLE_CLOUD_UNIVERSE_DOMAIN")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "googleapis.com".into());

    let result = (|| -> Result<(Vec<u8>, i32), schema_rs::Error> {
        let mut c = config_rs::Config::new()?;
        let mut options = vec![config_rs::ConfigOption::DsnUrl(pos[1].clone())];
        if pos[0] == "doc" {
            options.push(config_rs::ConfigOption::DocPath(doc_dir.clone()));
        }
        c.load(&cfg, &options)?;
        let dsn = datasource_rs::Dsn::new(c.dsn.url.clone());
        let analysis = datasource_rs::analyze(&dsn).map_err(|e| match e {
            datasource_rs::Error::Go(m) => schema_rs::Error::Go(m),
            datasource_rs::Error::Unsupported(m) => schema_rs::Error::Unsupported(m),
        })?;
        let datasource_rs::Analysis::Bigquery {
            project_id,
            dataset_id,
            schema_name,
            env: overlay,
        } = analysis
        else {
            panic!("not bigquery");
        };
        let mut full_env = env.clone();
        full_env.extend(overlay);
        let ctx = gcpauth::Ctx {
            http: tt.clone(),
            env: Arc::new(gcpauth::MapEnv(full_env)),
            clock: Arc::new(gcpauth::SystemClock),
            process: Arc::new(gcpauth::ProcessState::new()),
        };
        let opts = drivers_bq_rs::Options {
            endpoint: Some(format!("http://{addr}/bigquery/v2/")),
            ctx: Some(ctx),
            sleeper: Some(Arc::new(|_| {})),
            max_attempts: Some(30),
        };
        let mut s = drivers_bq_rs::analyze_bigquery_with(
            &project_id,
            &dataset_id,
            &schema_name,
            &[],
            opts,
        )?;
        c.modify_schema(&mut s)?;
        if pos[0] == "doc" {
            let mut out = Vec::new();
            let env = output_md_rs::GoEnv::process();
            output_md_rs::doc(&s, &c, true, false, None, &env, &mut out)?;
            return Ok((out, 0));
        }
        Ok((s.to_json_output(false), 0))
    })();
    let (stdout, code, unsupported) = match result {
        Ok((o, c)) => (String::from_utf8(o).unwrap(), c, None),
        Err(schema_rs::Error::Go(m)) => (format!("{m}\n"), 1, None),
        Err(schema_rs::Error::Unsupported(u)) => (String::new(), 3, Some(u)),
    };
    let stdout = stdout
        .replace(
            &format!("http://{addr}/bigquery/v2/"),
            &format!("https://bigquery.{ud}/bigquery/v2/"),
        )
        .replace(&format!("{w}/cwd/"), "")
        .replace(&w, "{{W}}");
    let mut docs = BTreeMap::new();
    if pos[0] == "doc"
        && let Ok(rd) = std::fs::read_dir(&doc_dir)
    {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.ends_with(".md") || n.ends_with(".json") {
                docs.insert(n, std::fs::read_to_string(e.path()).unwrap());
            }
        }
    }
    let _ = std::fs::remove_dir_all(&work);
    let api_reqs = sh.lock().unwrap().reqs.clone();
    let token_reqs = tt.reqs.lock().unwrap().clone();
    Run {
        stdout,
        code,
        api_reqs,
        token_reqs,
        docs,
        unsupported,
    }
}

/// Go's recorded API request headers without `X-Goog-Api-Client` (ADR-019).
fn adr019_go_headers(h: &Value) -> Value {
    let mut h = h.clone();
    if let Some(o) = h.as_object_mut()
        && let Some(v) = o.remove("X-Goog-Api-Client")
    {
        assert!(
            v.to_string().contains("gl-go/"),
            "unexpected X-Goog-Api-Client {v}"
        );
    }
    h
}

#[test]
fn replay_matches_go() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let mut names: Vec<String> = std::fs::read_dir(format!("{dir}/cases"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    let (mut ok, mut bad, mut reqs) = (0, Vec::new(), 0);
    for n in &names {
        let case: Value =
            serde_json::from_str(&std::fs::read_to_string(format!("{dir}/cases/{n}")).unwrap())
                .unwrap();
        let go: Value =
            serde_json::from_str(&std::fs::read_to_string(format!("{dir}/go/{n}")).unwrap())
                .unwrap();
        let r = run_case(&case);
        let mut why = Vec::new();
        let go_code = go["code"].as_i64().unwrap();
        if go_code == -999 {
            // Go never stopped retrying (the recording timed out): Rust must still have been
            // retrying when the test knob (`max_attempts: 30`) stopped it with the last error.
            if r.unsupported.is_some() || r.code != 1 || r.api_reqs.len() + r.token_reqs.len() < 30
            {
                why.push(format!(
                    "expected endless retries, got {:?} {}",
                    r.unsupported, r.stdout
                ));
            }
        } else {
            if let Some(u) = &r.unsupported {
                why.push(format!("unsupported: {u}"));
            }
            if go["stdout"].as_str().unwrap() != r.stdout {
                why.push(format!(
                    "stdout:\n--- go\n{}\n--- rust\n{}",
                    go["stdout"].as_str().unwrap(),
                    r.stdout
                ));
            }
            if go_code != i64::from(r.code) {
                why.push(format!("exit {go_code} vs {}", r.code));
            }
            let gd: BTreeMap<String, String> =
                serde_json::from_value(go["docs"].clone()).unwrap_or_default();
            if gd != r.docs {
                why.push("docs differ".into());
            }
            // API requests in order (Go recorded them at the MITM'd API host).
            let go_api: Vec<Value> = go["requests"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|q| q["host"].as_str().unwrap_or("").starts_with("bigquery."))
                .map(|q| json!({"method": q["method"], "uri": q["uri"], "headers": adr019_go_headers(&q["headers"])}))
                .collect();
            reqs += go_api.len();
            for q in &r.api_reqs {
                assert!(
                    q["headers"].get("X-Goog-Api-Client").is_none(),
                    "{n}: ADR-019: the port sent X-Goog-Api-Client"
                );
            }
            if go_api != r.api_reqs {
                why.push(format!(
                    "api requests:\n--- go\n{}\n--- rust\n{}",
                    serde_json::to_string_pretty(&go_api).unwrap(),
                    serde_json::to_string_pretty(&r.api_reqs).unwrap()
                ));
            }
            let go_tok: Vec<Value> = go["requests"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|q| q["host"].as_str() == Some("oauth2.googleapis.com"))
                .map(|q| json!({"method": q["method"], "url": "https://oauth2.googleapis.com/token", "body": q["body"]}))
                .collect();
            if go_tok != r.token_reqs {
                why.push(format!(
                    "token requests: go {go_tok:?} rust {:?}",
                    r.token_reqs
                ));
            }
        }
        if why.is_empty() {
            ok += 1;
        } else {
            bad.push(format!("{n}: {}", why.join("\n")));
        }
    }
    for b in &bad {
        eprintln!("MISMATCH {b}\n");
    }
    eprintln!(
        "{} scenarios: {ok} identical to Go ({reqs} API requests compared), {} mismatches",
        names.len(),
        bad.len()
    );
    assert!(bad.is_empty());
}

/// The recorded `sample/bigquery_crypto_zcash` and `sample/bigquery_census_bureau_international`
/// docs (generated by tbls from the live public datasets) rendered from the schema this crate
/// reads off the fake server serving those datasets (`sample_*` scenarios, default SVG ER
/// references, the zcash config of the Makefile's `doc_bigquery` target).
#[test]
fn sample_docs_reproduced() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let repo = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let (mut same, mut diff) = (0, Vec::new());
    for (case, sample) in [
        ("sample_crypto_zcash", "bigquery_crypto_zcash"),
        (
            "sample_census_bureau_international",
            "bigquery_census_bureau_international",
        ),
    ] {
        let mut c: Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{dir}/cases/{case}.json")).unwrap(),
        )
        .unwrap();
        // Same responses, default ER format (svg), JSON output: the schema is all we need.
        let cfg = c["files"]["cfg.yml"]
            .as_str()
            .unwrap()
            .replace("\ner:\n  format: mermaid\n", "");
        // The driver's output alone (no config); the config is applied below as `doc` does.
        c["files"]["cfg.yml"] = json!("");
        c["args"] = json!(["out", c["args"][1], "-c", "{{W}}/cfg.yml"]);
        let r = run_case(&c);
        assert_eq!(r.code, 0, "{}", r.stdout);
        let mut s = schema_rs::Schema::load_json(r.stdout.as_bytes()).unwrap();
        let cfg_path =
            std::env::temp_dir().join(format!("bq-sample-{}-{case}.yml", std::process::id()));
        std::fs::write(&cfg_path, &cfg).unwrap();
        let mut conf = config_rs::Config::new().unwrap();
        conf.load(cfg_path.to_str().unwrap(), &[]).unwrap();
        let _ = std::fs::remove_file(&cfg_path);
        conf.modify_schema(&mut s).unwrap();
        let md = output_md_rs::Md::new(&conf);
        let mut files = vec![("README.md".to_string(), {
            let mut o = Vec::new();
            md.output_schema(&mut o, &s).unwrap();
            o
        })];
        for &t in &s.tables {
            let mut o = Vec::new();
            md.output_table(&mut o, &s, t).unwrap();
            files.push((format!("{}.md", s.table(t).name), o));
        }
        for (name, got) in files {
            let want = std::fs::read(format!("{repo}/sample/{sample}/{name}")).unwrap();
            if want == got {
                same += 1;
            } else {
                if std::env::var("BQ_SHOW_DIFF").is_ok() {
                    eprintln!(
                        "--- want\n{}\n--- got\n{}",
                        String::from_utf8_lossy(&want),
                        String::from_utf8_lossy(&got)
                    );
                }
                diff.push(format!("{sample}/{name}"));
            }
        }
    }
    eprintln!(
        "sample docs: {same} identical, {} different {diff:?}",
        diff.len()
    );
    assert!(diff.is_empty());
    assert_eq!(same, 14);
}

/// Wave 11 (formerly declined to Go): a redirect from the API is followed with the auth
/// transport's `Authorization` on every hop (`http.Client` + `authTransport`), and
/// `bq://*detect-project-id*/...` detects the project (`GOOGLE_CLOUD_PROJECT`, else the
/// credentials' `project_id`, else Go's error).
#[test]
fn redirects_and_project_detection() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let base: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/cases/basic.json")).unwrap())
            .unwrap();

    // 1. The dataset GET is answered with a 307 to another path.
    let mut c = base.clone();
    c["name"] = json!("w11_redirect");
    let routes = c["scenario"]["routes"].as_array_mut().unwrap();
    let first = routes[0].clone();
    routes[0] = json!({
        "uri": first["uri"],
        "status": 307,
        "headers": {"Location": "/bigquery/v2/moved/ds?alt=json&prettyPrint=false"},
        "body": ""
    });
    routes.push(json!({
        "uri": "/bigquery/v2/moved/ds?alt=json&prettyPrint=false",
        "body": first["body"]
    }));
    let r = run_case(&c);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.stdout.contains("\"t1\""), "{}", r.stdout);
    let hops: Vec<&Value> = r
        .api_reqs
        .iter()
        .filter(|q| {
            let u = q["uri"].as_str().unwrap_or("");
            u.contains("/datasets/ds?") || u.contains("/moved/ds?")
        })
        .collect();
    assert_eq!(hops.len(), 2, "{:?}", r.api_reqs);
    for h in &hops {
        assert!(
            h["headers"]["Authorization"][0]
                .as_str()
                .is_some_and(|a| a.starts_with("Bearer ")),
            "{h}"
        );
    }
    assert!(
        hops[1]["headers"]["Referer"][0]
            .as_str()
            .is_some_and(|r| r
                .ends_with("/bigquery/v2/projects/proj/datasets/ds?alt=json&prettyPrint=false")),
        "{}",
        hops[1]
    );

    // 2. Project detection from GOOGLE_CLOUD_PROJECT.
    let mut c = base.clone();
    c["name"] = json!("w11_detect_env");
    c["args"][1] = json!("bq://*detect-project-id*/ds?creds={{W}}/home/creds.json");
    c["env"] = json!({"GOOGLE_CLOUD_PROJECT": "proj"});
    let r = run_case(&c);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.stdout.contains("\"t1\""), "{}", r.stdout);

    // 3. From the credentials file's project_id.
    let mut c = base.clone();
    c["name"] = json!("w11_detect_creds");
    c["args"][1] = json!("bq://*detect-project-id*/ds?creds={{W}}/home/creds.json");
    c["files"]["home/creds.json"] = json!(
        "{\"type\":\"authorized_user\",\"client_id\":\"cid\",\"client_secret\":\"csec\",\"refresh_token\":\"rtok\",\"project_id\":\"proj\"}"
    );
    let r = run_case(&c);
    assert_eq!(r.code, 0, "{}", r.stdout);

    // 4. Nothing to detect it from: Go's error, exit status 1.
    let mut c = base;
    c["name"] = json!("w11_detect_none");
    c["args"][1] = json!("bq://*detect-project-id*/ds?creds={{W}}/home/creds.json");
    let r = run_case(&c);
    assert_eq!(r.code, 1);
    assert_eq!(
        r.stdout,
        "unable to detect projectID, please refer to docs for DetectProjectID\n"
    );
}
