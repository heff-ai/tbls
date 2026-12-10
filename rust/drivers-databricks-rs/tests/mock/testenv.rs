//! A deterministic [`Env`] for tests and probes: every request goes over plain HTTP to the
//! mock, sleeps are recorded instead of slept, environment variables come from a map, the
//! clock is fixed and random bytes come from a counter.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use drivers_databricks_rs::env::{Env, HttpRequest, HttpResponse, TransportError};
use drivers_databricks_rs::transport::plain_round_trip;

pub struct TestEnv {
    pub addr: String,
    pub vars: BTreeMap<String, String>,
    pub now: i64,
    pub sleeps: Mutex<Vec<Duration>>,
    counter: Mutex<u8>,
}

impl TestEnv {
    pub fn new(addr: &str, vars: BTreeMap<String, String>) -> TestEnv {
        TestEnv {
            addr: addr.to_string(),
            vars,
            now: 1_765_000_000,
            sleeps: Mutex::new(Vec::new()),
            counter: Mutex::new(0),
        }
    }
}

impl Env for TestEnv {
    fn round_trip(&self, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
        plain_round_trip(&self.addr, req)
    }
    fn sleep(&self, d: Duration) {
        self.sleeps.lock().expect("lock").push(d);
    }
    fn getenv(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }
    fn now_unix(&self) -> i64 {
        self.now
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
}
