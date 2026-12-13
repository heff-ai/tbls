//! STS `AssumeRole` / `AssumeRoleWithWebIdentity` (awsQuery: a form-encoded request, XML
//! responses) and the `stscreds` providers' `Retrieve` (credentials v1.21.0).

use crate::awscfg::{self, Credentials};
use crate::client::{Client, OpError, OpRequest, OpResponse, OpResult};
use crate::goerr::{GoError, Layer, Leaf};
use crate::rt::Runtime;
use crate::schema::{self, Model};
use crate::sjson::Val;
use crate::xml::{self, XErr};

fn failed<T>(m: impl Into<String>) -> OpResult<T> {
    Err(crate::client::failure(m))
}

/// `url.QueryEscape`.
fn qe(s: &str) -> String {
    gohttp::url::query_escape(s)
}

/// The query serializer's body: `Action`, `Version` and the members, keys sorted.
fn form(action: &str, members: &[(&str, String)]) -> String {
    let mut kv: Vec<(String, String)> = vec![
        ("Action".into(), action.into()),
        ("Version".into(), "2011-06-15".into()),
    ];
    for (k, v) in members {
        kv.push(((*k).into(), v.clone()));
    }
    kv.sort_by(|a, b| a.0.cmp(&b.0));
    kv.iter()
        .map(|(k, v)| format!("{}={}", qe(k), qe(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn xerr_go(e: XErr) -> OpError {
    match e {
        XErr::Eof => OpError::Go(GoError::text("EOF")),
        XErr::Go(t) => OpError::Go(GoError::text(t)),
        XErr::Unsupported(u) => crate::client::failure(u),
    }
}

fn deser(e: OpError) -> OpError {
    match e {
        OpError::Go(g) => OpError::Go(g.wrap(Layer::Deserialization)),
        u => u,
    }
}

/// awsQuery `deserializeError`.
fn query_error(model: &Model, r: &OpResponse<'_>) -> OpError {
    let text = xml::decoder_text(r.body);
    let (code, message, body) = match xml::protocol_error_info(&text) {
        Ok((c, m, b)) => (
            if c.is_empty() {
                "UnknownError".to_string()
            } else {
                c
            },
            m,
            b,
        ),
        Err(e) => return deser(xerr_go(e)),
    };
    let message = if message.is_empty() {
        code.clone()
    } else {
        message
    };
    let Some(shape) = model.query_error_shape("sts", &code) else {
        return OpError::Go(GoError::leaf(Leaf::Api {
            code,
            message,
            modeled: false,
        }));
    };
    let v = match body.as_deref().filter(|b| !b.is_empty()) {
        Some(b) => {
            match xml::Deser::over_element(model, b).and_then(|mut d| d.read_struct(shape)) {
                Ok(v) => v,
                Err(e) => return deser(xerr_go(e)),
            }
        }
        None => Val::Struct(Vec::new()),
    };
    let code = shape
        .traits
        .aws_query_error
        .as_ref()
        .map(|(c, _)| c.clone())
        .unwrap_or_else(|| shape.id.rsplit('#').next().unwrap_or_default().to_string());
    let message = ["message", "Message"]
        .iter()
        .find_map(|m| shape.member(m).and_then(|mm| v.str(&mm.name)))
        .unwrap_or_default()
        .to_string();
    OpError::Go(GoError::leaf(Leaf::Api {
        code,
        message,
        modeled: true,
    }))
}

/// One STS operation: the deserialized `<Action>Result` (empty body: empty output).
fn call(rt: &Runtime, sts: &Client, req: &OpRequest, action: &str) -> OpResult<Val> {
    let model = schema::model().ok_or_else(|| crate::client::internal(schema::MODELS_MISSING))?;
    let out_shape = format!("com.amazonaws.sts#{action}Response");
    let de = |r: &OpResponse<'_>| -> OpResult<Val> {
        if !(200..300).contains(&r.status) {
            return Err(query_error(model, r));
        }
        if r.body.is_empty() {
            return Ok(Val::Struct(Vec::new()));
        }
        let text = xml::decoder_text(r.body);
        let shape = model
            .shape(&out_shape)
            .ok_or_else(|| crate::client::internal(&format!("unknown shape {out_shape}")))?;
        let mut d = xml::Deser::at_element(model, &text, &format!("{action}Result"))
            .map_err(|e| deser(xerr_go(e)))?;
        d.read_struct(shape).map_err(xerr_go)
    };
    sts.invoke(rt, req, &de)
}

fn sts_request(
    action: &'static str,
    body: String,
    anonymous: bool,
    retry_codes: Vec<String>,
) -> OpRequest {
    OpRequest {
        op: action,
        method: "POST",
        path: "/".into(),
        query: Vec::new(),
        headers: vec![(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        body: body.into_bytes(),
        anonymous,
        resource_arn: None,
        retry_codes,
    }
}

/// `validateCredentials` + the credentials of an output.
fn credentials(out: &Val) -> Result<Credentials, String> {
    let Some(c) = out.get("Credentials") else {
        return Err("validate credentials, response did not contain credentials".into());
    };
    let s = |k: &str| c.str(k).unwrap_or_default().to_string();
    let account_id = out
        .get("AssumedRoleUser")
        .and_then(|u| u.str("Arn"))
        .map(|arn| {
            let parts: Vec<&str> = arn.split(':').collect();
            parts
                .get(4)
                .filter(|_| parts.len() >= 5)
                .map(|p| p.to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    Ok(Credentials {
        access_key_id: s("AccessKeyId"),
        secret_access_key: s("SecretAccessKey"),
        session_token: s("SessionToken"),
        account_id,
        // A missing Expiration is the zero time.Time (year 1).
        expires: Some(c.int("Expiration").unwrap_or(ZERO_TIME)),
    })
}

/// `time.Time{}` in Unix nanoseconds (saturated: before any clock this port meets).
pub const ZERO_TIME: i64 = i64::MIN;

/// `AssumeRoleProvider.Retrieve` (`duration_seconds` Some), or a direct `sts.AssumeRole`
/// call without `DurationSeconds` (None: the member is omitted and STS applies its default
/// of one hour, as gosnowflake's WIF role chaining does).
pub fn assume_role(
    rt: &Runtime,
    sts: &Client,
    role_arn: &str,
    session_name: &str,
    duration_seconds: Option<i64>,
    external_id: Option<&str>,
) -> OpResult<Credentials> {
    let session = if session_name.is_empty() {
        format!("aws-go-sdk-{}", rt.wall_now())
    } else {
        session_name.to_string()
    };
    let req = sts_request(
        "AssumeRole",
        assume_role_form(role_arn, session, duration_seconds, external_id),
        false,
        Vec::new(),
    );
    let out = call(rt, sts, &req, "AssumeRole")?;
    credentials(&out).map_err(|t| OpError::Go(GoError::text(t)))
}

/// The awsQuery body of `AssumeRole`.
fn assume_role_form(
    role_arn: &str,
    session: String,
    duration_seconds: Option<i64>,
    external_id: Option<&str>,
) -> String {
    let mut members = Vec::new();
    if let Some(d) = duration_seconds {
        members.push(("DurationSeconds", (d as i32).to_string()));
    }
    members.push(("RoleArn", role_arn.to_string()));
    members.push(("RoleSessionName", session));
    if let Some(e) = external_id {
        members.push(("ExternalId", e.to_string()));
    }
    form("AssumeRole", &members)
}

/// `WebIdentityRoleProvider.Retrieve`.
pub fn assume_role_with_web_identity(
    rt: &Runtime,
    sts: &Client,
    token_file: &str,
    role_arn: &str,
    session_name: &str,
) -> OpResult<Credentials> {
    let token = match awscfg::read_file(token_file) {
        Ok(b) => b,
        Err(schema_rs::Error::Go(e)) => {
            return Err(OpError::Go(GoError::text(format!(
                "failed to retrieve jwt from provide source, unable to read file at {token_file}: {e}"
            ))));
        }
        Err(schema_rs::Error::Unsupported(u)) => return failed(u),
    };
    // A form value is text here: invalid bytes become U+FFFD (Go escapes the raw bytes).
    let token = String::from_utf8_lossy(&token).into_owned();
    let session = if session_name.is_empty() {
        rt.now().to_string()
    } else {
        session_name.to_string()
    };
    let members = vec![
        ("RoleArn", role_arn.to_string()),
        ("RoleSessionName", session),
        ("WebIdentityToken", token),
    ];
    let req = sts_request(
        "AssumeRoleWithWebIdentity",
        form("AssumeRoleWithWebIdentity", &members),
        true,
        vec!["InvalidIdentityToken".into()],
    );
    let out = match call(rt, sts, &req, "AssumeRoleWithWebIdentity") {
        Ok(o) => o,
        Err(OpError::Go(e)) => {
            return Err(OpError::Go(e.prefix("failed to retrieve credentials, ")));
        }
        Err(u) => return Err(u),
    };
    credentials(&out).map_err(|t| OpError::Go(GoError::text(t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        assert_eq!(
            form(
                "AssumeRole",
                &[
                    ("RoleSessionName", "a b".into()),
                    ("DurationSeconds", "900".into())
                ]
            ),
            "Action=AssumeRole&DurationSeconds=900&RoleSessionName=a+b&Version=2011-06-15"
        );
    }

    /// `stscreds.AssumeRoleProvider` always sends `DurationSeconds`; gosnowflake's WIF role
    /// chaining calls `sts.AssumeRole` without it (nil `*int32`: the member is not
    /// serialized).
    #[test]
    fn assume_role_duration_as_go() {
        assert_eq!(
            assume_role_form("arn:aws:iam::1:role/r", "s".into(), Some(900), None),
            "Action=AssumeRole&DurationSeconds=900&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fr&RoleSessionName=s&Version=2011-06-15"
        );
        assert_eq!(
            assume_role_form(
                "arn:aws:iam::1:role/r",
                "identity-federation-session".into(),
                None,
                None
            ),
            "Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fr&RoleSessionName=identity-federation-session&Version=2011-06-15"
        );
    }
}
