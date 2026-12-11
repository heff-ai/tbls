//! A deterministic [`Env`] for tests and probes: every request goes over plain HTTP to the
//! mock, sleeps are recorded instead of slept, environment variables come from a map, the
//! clock is fixed and random bytes come from a counter.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use drivers_databricks_rs::env::{Env, HttpRequest, HttpResponse, TransportError};
use drivers_databricks_rs::transport::plain_client_do;

pub struct TestEnv {
    pub addr: String,
    pub vars: BTreeMap<String, String>,
    pub now: i64,
    pub sleeps: Mutex<Vec<Duration>>,
    counter: Mutex<u8>,
    /// Virtual clock (nanoseconds since the epoch), advanced by `sleep`.
    clock: Mutex<i128>,
    /// Lines written through `Env::log` (Go's standard logger), without time stamps.
    pub logs: Mutex<Vec<String>>,
    /// Also print logged lines on stderr (probes), as the real environment does.
    pub echo_logs: bool,
}

impl TestEnv {
    pub fn new(addr: &str, vars: BTreeMap<String, String>) -> TestEnv {
        TestEnv {
            addr: addr.to_string(),
            vars,
            now: 1_765_000_000,
            sleeps: Mutex::new(Vec::new()),
            counter: Mutex::new(0),
            clock: Mutex::new(1_765_000_000 * 1_000_000_000),
            logs: Mutex::new(Vec::new()),
            echo_logs: false,
        }
    }
}

impl Env for TestEnv {
    fn open_browser(&self, url: &str) -> Result<(), String> {
        self.logs
            .lock()
            .expect("lock")
            .push(format!("BROWSER {url}"));
        Err("no browser in tests".into())
    }
    fn round_trip(&self, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
        plain_client_do(&self.addr, req)
    }
    fn sleep(&self, d: Duration) {
        self.sleeps.lock().expect("lock").push(d);
        *self.clock.lock().expect("lock") += d.as_nanos() as i128;
    }
    fn getenv(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }
    fn now_unix(&self) -> i64 {
        self.now
    }
    fn now_nanos(&self) -> i128 {
        *self.clock.lock().expect("lock")
    }
    fn random_bytes(&self, buf: &mut [u8]) {
        let mut c = self.counter.lock().expect("lock");
        for b in buf.iter_mut() {
            *c = c.wrapping_add(1);
            *b = *c;
        }
    }
    fn file_exists(&self, _path: &str) -> bool {
        false
    }
    fn log(&self, msg: &str) {
        self.logs.lock().expect("lock").push(msg.to_string());
        if self.echo_logs {
            eprintln!(
                "{} {msg}",
                drivers_databricks_rs::goutil::log_stamp(self.now_unix())
            );
        }
    }
}
