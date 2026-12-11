//! Tokens and the token caches of both libraries: `auth.CachedTokenProvider` (225s early
//! expiry, asynchronous refresh while stale) and `oauth2.ReuseTokenSource` (10s expiry
//! delta), plus `oauth2.StaticTokenSource`.

use std::sync::{Arc, Mutex};

use crate::Error;
use crate::gotime::{Clock, Instant, SECOND};

/// A token (`auth.Token` / `oauth2.Token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub value: String,
    /// The token type as the provider set it ("" means Bearer when the header is set).
    pub token_type: String,
    /// None = Go's zero `time.Time` (never expires).
    pub expiry: Option<Instant>,
    /// `token.MetadataString("auth.google.tokenSource")` ("compute-metadata" skips the
    /// universe-domain check).
    pub token_source: String,
}

impl Token {
    /// `Authorization` header value as `cloud.google.com/go/auth` sets it.
    pub fn auth_header(&self) -> String {
        let typ = if self.token_type.is_empty() {
            "Bearer"
        } else {
            &self.token_type
        };
        format!("{typ} {}", self.value)
    }

    /// `oauth2.Token.Type()` (normalised type).
    pub fn oauth2_type(&self) -> String {
        let t = &self.token_type;
        if t.eq_ignore_ascii_case("bearer") {
            "Bearer".into()
        } else if t.eq_ignore_ascii_case("mac") {
            "MAC".into()
        } else if t.eq_ignore_ascii_case("basic") {
            "Basic".into()
        } else if !t.is_empty() {
            t.clone()
        } else {
            "Bearer".into()
        }
    }
}

/// A token error with what Go's error chain lets callers test (`bigquery`'s
/// `retryableError` walks it): a `Temporary()` error in the chain (`auth.Error` with
/// status 500/503/408/429, or a transport error), a `Timeout()` one, or
/// `io.ErrUnexpectedEOF`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokErr {
    pub err: Error,
    pub temporary: bool,
    pub timeout: bool,
    pub unexpected_eof: bool,
}

impl From<Error> for TokErr {
    fn from(err: Error) -> Self {
        TokErr {
            err,
            temporary: false,
            timeout: false,
            unexpected_eof: false,
        }
    }
}

impl TokErr {
    /// `fmt.Errorf(prefix + "%w", err)`: the chain is kept.
    pub fn wrap(self, prefix: &str) -> TokErr {
        TokErr {
            err: crate::authlib::wrap(prefix, self.err),
            ..self
        }
    }

    /// An `auth.Error` / `oauth2.RetrieveError` for an HTTP status.
    pub fn status(err: Error, code: u16) -> TokErr {
        TokErr {
            err,
            temporary: matches!(code, 500 | 503 | 408 | 429),
            timeout: false,
            unexpected_eof: false,
        }
    }

    /// A `client.Do` error wrapped with `%w` (or returned as is) under `prefix`.
    pub fn transport(prefix: &str, e: &crate::http::HttpError) -> TokErr {
        use crate::http::HttpError;
        match e {
            HttpError::Do {
                text,
                timeout,
                temporary,
                ..
            } => TokErr {
                err: Error::Go(format!("{prefix}{text}")),
                temporary: *temporary,
                timeout: *timeout,
                unexpected_eof: false,
            },
            HttpError::ReadBody(t) => TokErr {
                err: Error::Go(format!("{prefix}{t}")),
                temporary: false,
                timeout: false,
                unexpected_eof: t == "unexpected EOF",
            },
            HttpError::NewRequest(t) => Error::Go(format!("{prefix}{t}")).into(),
            // A transport that could not give Go's text reports its own.
            HttpError::Unsupported(u) => Error::Go(format!("{prefix}{u}")).into(),
        }
    }

    /// `bigquery.retryableError` applied to the token error alone (the caller also checks
    /// the whole `*url.Error` text for "connection refused" / "connection reset").
    pub fn retryable_for_bigquery(&self) -> bool {
        self.temporary || self.timeout || self.unexpected_eof
    }
}

pub type TResult<T> = std::result::Result<T, TokErr>;

pub trait TokenProvider: Send + Sync {
    fn token(&self) -> TResult<Token>;

    /// True for [`AuthCache`] (`auth.NewCachedTokenProvider` returns it unchanged).
    fn is_auth_cache(&self) -> bool {
        false
    }
}

const DEFAULT_EXPIRY_DELTA: i128 = 225 * SECOND;

#[derive(Default)]
struct CacheState {
    cached: Option<Token>,
    refresh_running: bool,
    refresh_err: bool,
}

/// `auth.cachedTokenProvider`.
pub struct AuthCache {
    tp: Arc<dyn TokenProvider>,
    expire_early: i128,
    blocking: bool,
    state: Arc<Mutex<CacheState>>,
    clock: Arc<dyn Clock>,
}

fn is_valid_early(t: &Option<Token>, early: i128, now: Instant) -> bool {
    match t {
        None => false,
        Some(t) if t.value.is_empty() => false,
        Some(Token { expiry: None, .. }) => true,
        Some(Token {
            expiry: Some(e), ..
        }) => !(e.add_nanos(-early) < now),
    }
}

/// `auth.NewCachedTokenProvider(tp, &CachedTokenProviderOptions{ExpireEarly: 0,
/// DisableAsyncRefresh: false})` (also with nil options: same defaults).
pub fn auth_cache(tp: Arc<dyn TokenProvider>, clock: Arc<dyn Clock>) -> Arc<dyn TokenProvider> {
    if tp.is_auth_cache() {
        return tp;
    }
    Arc::new(AuthCache {
        tp,
        expire_early: DEFAULT_EXPIRY_DELTA,
        blocking: false,
        state: Arc::new(Mutex::new(CacheState::default())),
        clock,
    })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

enum State {
    Fresh,
    Stale,
    Invalid,
}

impl AuthCache {
    fn state(&self) -> State {
        let st = lock(&self.state);
        let now = self.clock.now();
        match &st.cached {
            None => State::Invalid,
            Some(t) if t.value.is_empty() => State::Invalid,
            Some(Token { expiry: None, .. }) => State::Fresh,
            Some(Token {
                expiry: Some(e), ..
            }) => {
                if now > *e {
                    State::Invalid
                } else if now > e.add_nanos(-self.expire_early) {
                    State::Stale
                } else {
                    State::Fresh
                }
            }
        }
    }

    fn blocking(&self) -> TResult<Token> {
        let mut st = lock(&self.state);
        st.refresh_err = false;
        if is_valid_early(&st.cached, self.expire_early, self.clock.now())
            && let Some(t) = &st.cached
        {
            return Ok(t.clone());
        }
        let t = self.tp.token()?;
        st.cached = Some(t.clone());
        Ok(t)
    }

    fn refresh_async(&self) {
        let mut st = lock(&self.state);
        if st.refresh_running || st.refresh_err {
            return;
        }
        st.refresh_running = true;
        let tp = self.tp.clone();
        let state = self.state.clone();
        std::thread::spawn(move || {
            let r = tp.token();
            let mut st = lock(&state);
            st.refresh_running = false;
            match r {
                Ok(t) => st.cached = Some(t),
                Err(_) => st.refresh_err = true,
            }
        });
    }
}

impl TokenProvider for AuthCache {
    fn token(&self) -> TResult<Token> {
        if self.blocking {
            return self.blocking();
        }
        match self.state() {
            // Fresh and Stale are only computed from a cached token: the blocking refresh
            // covers the impossible empty cache.
            State::Fresh => match lock(&self.state).cached.clone() {
                Some(t) => Ok(t),
                None => self.blocking(),
            },
            State::Stale => {
                self.refresh_async();
                let cached = lock(&self.state).cached.clone();
                match cached {
                    Some(t) => Ok(t),
                    None => self.blocking(),
                }
            }
            State::Invalid => self.blocking(),
        }
    }

    fn is_auth_cache(&self) -> bool {
        true
    }
}

/// `oauth2.ReuseTokenSource(t, src)` / `ReuseTokenSourceWithExpiry(t, src, early)`.
pub struct Reuse {
    t: Mutex<Option<Token>>,
    src: Arc<dyn TokenProvider>,
    /// 0 = the default 10s.
    expiry_delta: i128,
    clock: Arc<dyn Clock>,
}

impl Reuse {
    pub fn new(initial: Option<Token>, src: Arc<dyn TokenProvider>, clock: Arc<dyn Clock>) -> Self {
        Reuse {
            t: Mutex::new(initial),
            src,
            expiry_delta: 0,
            clock,
        }
    }
}

/// `oauth2.Token.Valid()` with the token's expiry delta.
fn oauth2_valid(t: &Option<Token>, delta: i128, now: Instant) -> bool {
    let delta = if delta == 0 { 10 * SECOND } else { delta };
    match t {
        None => false,
        Some(t) if t.value.is_empty() => false,
        Some(Token { expiry: None, .. }) => true,
        Some(Token {
            expiry: Some(e), ..
        }) => !(e.add_nanos(-delta) < now),
    }
}

impl TokenProvider for Reuse {
    fn token(&self) -> TResult<Token> {
        let mut t = lock(&self.t);
        if oauth2_valid(&t, self.expiry_delta, self.clock.now())
            && let Some(tok) = t.as_ref()
        {
            return Ok(tok.clone());
        }
        let n = self.src.token()?;
        *t = Some(n.clone());
        Ok(n)
    }
}

/// `oauth2.StaticTokenSource(tok)`: always the same token, even after it expires.
pub struct Static(pub Token);

impl TokenProvider for Static {
    fn token(&self) -> TResult<Token> {
        Ok(self.0.clone())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    struct FixedClock(AtomicI64);
    impl Clock for FixedClock {
        fn now(&self) -> Instant {
            Instant(i128::from(self.0.load(Ordering::SeqCst)) * SECOND)
        }
    }

    struct Counter {
        n: AtomicUsize,
        clock: Arc<FixedClock>,
    }
    impl TokenProvider for Counter {
        fn token(&self) -> TResult<Token> {
            let n = self.n.fetch_add(1, Ordering::SeqCst);
            Ok(Token {
                value: format!("t{n}"),
                token_type: String::new(),
                expiry: Some(self.clock.now().add_secs(3600)),
                token_source: String::new(),
            })
        }
    }

    #[test]
    fn auth_cache_states() {
        let clock = Arc::new(FixedClock(AtomicI64::new(1000)));
        let src = Arc::new(Counter {
            n: AtomicUsize::new(0),
            clock: clock.clone(),
        });
        let c = auth_cache(src.clone(), clock.clone());
        assert_eq!(c.token().map(|t| t.value).ok(), Some("t0".into()));
        // fresh
        clock.0.store(1000 + 3600 - 226, Ordering::SeqCst);
        assert_eq!(c.token().map(|t| t.value).ok(), Some("t0".into()));
        // invalid: blocking refresh
        clock.0.store(1000 + 3601, Ordering::SeqCst);
        assert_eq!(c.token().map(|t| t.value).ok(), Some("t1".into()));
        // Reuse: 10s delta
        let r = Reuse::new(None, src, clock.clone());
        let a = r.token().map(|t| t.value).ok();
        clock.0.store(1000 + 3601 + 3590, Ordering::SeqCst);
        assert_eq!(r.token().map(|t| t.value).ok(), a);
        clock.0.store(1000 + 3601 + 3591, Ordering::SeqCst);
        assert_ne!(r.token().map(|t| t.value).ok(), a);
    }
}
