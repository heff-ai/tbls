//! Go error values of the AWS SDK as chains (outermost first), so that `err.Error()` and the
//! `errors.As` checks the retryers make (`RetryableError()`, `ConnectionError()`,
//! `*net.DNSError`, `HTTPStatusCode()`, `ErrorCode()`, ...) give what Go gives.

use std::fmt;

/// One wrapper of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    /// `fmt.Errorf("<prefix>%w", err)` (no interfaces of its own).
    Wrap(String),
    /// `smithy.OperationError`: `operation error <svc>: <op>, `.
    Operation { service: String, op: String },
    /// `retry.MaxAttemptsError`: `exceeded maximum number of attempts, <n>, `.
    MaxAttempts(usize),
    /// `awshttp.ResponseError` over `smithyhttp.ResponseError` (`HTTPStatusCode()`):
    /// `https response error StatusCode: <s>, RequestID: <id>, `.
    AwsResponse { status: u16, request_id: String },
    /// `smithyhttp.ResponseError` alone: `http response error StatusCode: <s>, `.
    SmithyResponse { status: u16 },
    /// `smithyhttp.RequestSendError` (`ConnectionError() == true`): `request send failed, `.
    RequestSend,
    /// `smithy.DeserializationError`: `deserialization failed, `.
    Deserialization,
    /// `retry.retryableClockSkewError` (`RetryableError() == true`):
    /// `Probable clock skew error: `.
    ClockSkew,
    /// `aws.RequestCanceledError` (`CanceledError() == true`): `request canceled, `.
    RequestCanceled,
    /// A wrapper with `RetryableError() == true` and the wrapped text (imds `retryableError`).
    Retryable,
    /// A wrapper with `RetryableError() == false` and the wrapped text.
    NotRetryable,
}

/// The innermost error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leaf {
    /// A plain `errors.New`/`fmt.Errorf` text.
    Text(String),
    /// An API error: `api error <code>: <msg>` (`*smithy.GenericAPIError`) or, for modeled
    /// errors, `<code>: <msg>`.
    Api {
        code: String,
        message: String,
        modeled: bool,
    },
    /// A `*url.Error` from `http.Client.Do` (`<Op> "<url>": <cause>`); the flags describe a
    /// `*net.DNSError` in its cause chain.
    Url {
        text: String,
        dns: Option<Dns>,
    },
    /// `errors.Join(a, b)`.
    Join(Box<GoError>, Box<GoError>),
    /// endpointcreds' `*client.EndpointError` (`<code>: <message>`, with its own
    /// `HTTPStatusCode()`; a modeled API error).
    Endpoint {
        code: String,
        message: String,
        status: u16,
    },
}

/// A `*net.DNSError`'s `IsNotFound` and `Temporary()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dns {
    pub not_found: bool,
    pub temporary: bool,
}

/// A Go error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoError {
    pub layers: Vec<Layer>,
    pub leaf: Leaf,
}

enum Item<'a> {
    Layer(&'a Layer),
    Leaf(&'a Leaf),
}

impl GoError {
    pub fn text(s: impl Into<String>) -> GoError {
        GoError {
            layers: Vec::new(),
            leaf: Leaf::Text(s.into()),
        }
    }

    pub fn leaf(leaf: Leaf) -> GoError {
        GoError {
            layers: Vec::new(),
            leaf,
        }
    }

    /// Wraps the error in an outer layer.
    pub fn wrap(mut self, l: Layer) -> GoError {
        self.layers.insert(0, l);
        self
    }

    /// `fmt.Errorf(prefix + "%w", err)`.
    pub fn prefix(self, p: impl Into<String>) -> GoError {
        self.wrap(Layer::Wrap(p.into()))
    }

    /// Visit the chain's error values in `errors.As` order until `f` returns `Some`.
    fn visit<'a, T>(&'a self, f: &mut dyn FnMut(Item<'a>) -> Option<T>) -> Option<T> {
        for l in &self.layers {
            if let Some(v) = f(Item::Layer(l)) {
                return Some(v);
            }
        }
        match &self.leaf {
            Leaf::Join(a, b) => {
                if let Some(v) = a.visit(f) {
                    return Some(v);
                }
                b.visit(f)
            }
            l => f(Item::Leaf(l)),
        }
    }

    /// The first `RetryableError()` in the chain.
    pub fn retryable_error(&self) -> Option<bool> {
        self.visit(&mut |i| match i {
            Item::Layer(Layer::ClockSkew) | Item::Layer(Layer::Retryable) => Some(true),
            Item::Layer(Layer::NotRetryable) => Some(false),
            _ => None,
        })
    }

    /// Whether the first `CanceledError()` in the chain says true.
    pub fn canceled(&self) -> bool {
        self.visit(&mut |i| match i {
            Item::Layer(Layer::RequestCanceled) => Some(true),
            _ => None,
        })
        .unwrap_or(false)
    }

    /// The first `*net.DNSError`.
    pub fn dns_error(&self) -> Option<Dns> {
        self.visit(&mut |i| match i {
            Item::Leaf(Leaf::Url { dns: Some(d), .. }) => Some(*d),
            _ => None,
        })
    }

    /// `errors.As(err, &conErr) && conErr.ConnectionError()`.
    pub fn connection_error(&self) -> bool {
        self.visit(&mut |i| match i {
            Item::Layer(Layer::RequestSend) => Some(true),
            _ => None,
        })
        .unwrap_or(false)
    }

    /// The first `*url.Error`'s text.
    pub fn url_error(&self) -> Option<String> {
        self.visit(&mut |i| match i {
            Item::Leaf(Leaf::Url { text, .. }) => Some(text.clone()),
            _ => None,
        })
    }

    /// The first `HTTPStatusCode()`.
    pub fn http_status(&self) -> Option<u16> {
        self.visit(&mut |i| match i {
            Item::Layer(Layer::AwsResponse { status, .. })
            | Item::Layer(Layer::SmithyResponse { status })
            | Item::Leaf(Leaf::Endpoint { status, .. }) => Some(*status),
            _ => None,
        })
    }

    /// The first `ErrorCode()` and whether that API error is modeled.
    pub fn error_code(&self) -> Option<(String, bool)> {
        self.visit(&mut |i| match i {
            Item::Leaf(Leaf::Api { code, modeled, .. }) => Some((code.clone(), *modeled)),
            Item::Leaf(Leaf::Endpoint { code, .. }) => Some((code.clone(), true)),
            _ => None,
        })
    }
}

impl fmt::Display for GoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for l in &self.layers {
            match l {
                Layer::Wrap(p) => f.write_str(p)?,
                Layer::Operation { service, op } => {
                    write!(f, "operation error {service}: {op}, ")?
                }
                Layer::MaxAttempts(n) => {
                    write!(f, "exceeded maximum number of attempts, {n}, ")?
                }
                Layer::AwsResponse { status, request_id } => write!(
                    f,
                    "https response error StatusCode: {status}, RequestID: {request_id}, "
                )?,
                Layer::SmithyResponse { status } => {
                    write!(f, "http response error StatusCode: {status}, ")?
                }
                Layer::RequestSend => f.write_str("request send failed, ")?,
                Layer::Deserialization => f.write_str("deserialization failed, ")?,
                Layer::ClockSkew => f.write_str("Probable clock skew error: ")?,
                Layer::RequestCanceled => f.write_str("request canceled, ")?,
                Layer::Retryable | Layer::NotRetryable => {}
            }
        }
        match &self.leaf {
            Leaf::Text(t) => f.write_str(t),
            Leaf::Api {
                code,
                message,
                modeled: false,
            } => write!(f, "api error {code}: {message}"),
            Leaf::Api { code, message, .. } => write!(f, "{code}: {message}"),
            Leaf::Url { text, .. } => f.write_str(text),
            Leaf::Join(a, b) => write!(f, "{a}\n{b}"),
            Leaf::Endpoint { code, message, .. } => write!(f, "{code}: {message}"),
        }
    }
}

/// A transport error text (`*url.Error` from `http.Client.Do`), with the `*net.DNSError` of
/// its cause recognized from Go's `lookup <host>[ on <server>]: <reason>` text.
pub fn url_leaf(text: String) -> Leaf {
    let dns = (text.contains(": lookup ") || text.contains("lookup ")).then(|| {
        let reason = text.rsplit(": ").next().unwrap_or_default();
        Dns {
            not_found: reason == "no such host",
            temporary: reason == "server misbehaving" || reason == "i/o timeout",
        }
    });
    Leaf::Url { text, dns }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_chain() {
        let e = GoError::leaf(Leaf::Api {
            code: "InternalServerError".into(),
            message: "boom".into(),
            modeled: true,
        })
        .wrap(Layer::AwsResponse {
            status: 500,
            request_id: "R".into(),
        })
        .wrap(Layer::MaxAttempts(4))
        .wrap(Layer::Operation {
            service: "DynamoDB".into(),
            op: "ListTables".into(),
        });
        assert_eq!(
            e.to_string(),
            "operation error DynamoDB: ListTables, exceeded maximum number of attempts, 4, https response error StatusCode: 500, RequestID: R, InternalServerError: boom"
        );
        assert_eq!(e.http_status(), Some(500));
        assert_eq!(e.error_code(), Some(("InternalServerError".into(), true)));
    }

    #[test]
    fn dns_flags() {
        let e = GoError::leaf(url_leaf(
            "Post \"https://x/\": dial tcp: lookup x on 127.0.0.53:53: no such host".into(),
        ))
        .wrap(Layer::RequestSend);
        assert_eq!(
            e.dns_error(),
            Some(Dns {
                not_found: true,
                temporary: false
            })
        );
        assert!(e.connection_error());
    }
}
