//! The protocols' error deserializers (`awsjson`, `restjson1`, `awsquery` of smithy-go
//! v1.28.9): the error code and message, modeled errors deserialized with their schema, and
//! `smithy.GenericAPIError` otherwise.

use gcpauth::gojson::{self, FieldDef, Kind, StructDef, Ty};

use crate::client::{OpError, OpResponse, OpResult};
use crate::goerr::{GoError, Layer, Leaf};
use crate::schema::{Model, Shape};
use crate::sjson::{DErr, Deser, Val};

static PROTOCOL_ERROR_INFO: StructDef = StructDef {
    name: "ProtocolErrorInfo",
    type_string: "json.ProtocolErrorInfo",
    fields: &[
        FieldDef {
            name: "__type",
            ty: Ty::Str,
            embedded_in: None,
        },
        FieldDef {
            name: "Message",
            ty: Ty::Str,
            embedded_in: None,
        },
    ],
};

fn deser_err(t: String) -> OpError {
    OpError::Go(GoError::text(t).wrap(Layer::Deserialization))
}

/// `internaljson.GetProtocolErrorInfo(json.NewDecoder(body))` with `UseNumber`: (type,
/// message, code).
fn protocol_error_info(body: &[u8]) -> OpResult<(String, String, String)> {
    let (s, e) = match gojson::decoder_first_value(body) {
        Ok(r) => r,
        Err(t) if t == "EOF" => return Ok(Default::default()),
        Err(t) if t == gojson::UNSUPPORTED_SYNTAX => {
            return Err(OpError::Unsupported(
                "a JSON syntax error text that is not reproduced".into(),
            ));
        }
        Err(t) => return Err(deser_err(format!("failed to decode response body, {t}"))),
    };
    let rec = match gojson::decoder_decode_struct(body, &PROTOCOL_ERROR_INFO) {
        Ok(r) => r,
        Err(gojson::DecodeError::Go(t)) => {
            return Err(deser_err(format!("failed to decode response body, {t}")));
        }
        Err(gojson::DecodeError::Unsupported(t)) => return Err(OpError::Unsupported(t)),
    };
    // `Code any`: a string value of the last key that folds to "code".
    let mut code = String::new();
    let node = gojson::parse_valid(body.get(s..e).unwrap_or_default());
    if let Kind::Object(members) = node.kind {
        for (k, v) in members {
            let folded: String = k
                .chars()
                .map(|c| match c {
                    'a'..='z' => c.to_ascii_uppercase(),
                    '\u{017F}' => 'S',
                    '\u{212A}' => 'K',
                    c => c,
                })
                .collect();
            if folded == "CODE" {
                code = match v.kind {
                    Kind::String(s) => s,
                    _ => String::new(),
                };
            }
        }
    }
    Ok((rec.str("__type"), rec.str("Message"), code))
}

/// `internaljson.SanitizeErrorCode`.
fn sanitize_error_code(code: &str) -> String {
    let c = code.split(':').next().unwrap_or_default();
    match c.find('#') {
        Some(i) => c[i + 1..].to_string(),
        None => c.to_string(),
    }
}

/// A modeled error value of a JSON protocol: its code (the generated `ErrorCode()` default,
/// the shape name; awsQuery codes only apply to awsQuery services) and the message member the
/// deserializer set.
fn modeled(shape: &Shape, v: &Val) -> GoError {
    let code = shape.id.rsplit('#').next().unwrap_or_default().to_string();
    let message = ["message", "Message"]
        .iter()
        .find_map(|m| shape.member(m).and_then(|mm| v.str(&mm.name)))
        .unwrap_or_default()
        .to_string();
    GoError::leaf(Leaf::Api {
        code,
        message,
        modeled: true,
    })
}

fn derr(e: DErr) -> OpError {
    match e {
        DErr::Go(t) => OpError::Go(GoError::text(t).wrap(Layer::Deserialization)),
        DErr::Unsupported(u) => OpError::Unsupported(u),
    }
}

/// awsJson1_0 `deserializeError` (and restJson1's, with `rest`: the modeled error is read by
/// the HTTP-binding deserializer with JSON names).
pub fn json_error(model: &Model, service: &str, r: &OpResponse<'_>, rest: bool) -> OpError {
    let (typ, msg, code) = match protocol_error_info(r.body) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let header_code = r.header.get("X-Amzn-Errortype");
    let mut error_code = "UnknownError".to_string();
    let mut message = error_code.clone();
    if !header_code.is_empty() {
        error_code = header_code.to_string();
    } else if !typ.is_empty() {
        error_code = typ;
    } else if !code.is_empty() {
        error_code = code;
    }
    if !msg.is_empty() {
        message = msg;
    }
    let error_code = sanitize_error_code(&error_code);
    let Some(shape) = model.error_shape(service, &error_code) else {
        return OpError::Go(GoError::leaf(Leaf::Api {
            code: error_code,
            message,
            modeled: false,
        }));
    };
    if r.body.is_empty() {
        // awsJson skips the empty body; restJson1 reads "{}".
        return OpError::Go(modeled(shape, &Val::Struct(Vec::new())));
    }
    if rest && shape.members.iter().any(|m| m.traits.http_header.is_some()) {
        return OpError::Unsupported("a modeled error with header-bound members".into());
    }
    match Deser::new(model, r.body, rest).read_struct(shape) {
        Ok(v) => OpError::Go(modeled(shape, &v)),
        Err(e) => derr(e),
    }
}

/// Deserialize a JSON success payload (`len(payload) == 0`: an empty output).
pub fn json_output(
    model: &Model,
    shape_id: &str,
    body: &[u8],
    use_json_name: bool,
) -> OpResult<Val> {
    let shape = model
        .shape(shape_id)
        .ok_or_else(|| OpError::Unsupported(format!("unknown shape {shape_id}")))?;
    if body.is_empty() {
        return Ok(Val::Struct(Vec::new()));
    }
    Deser::new(model, body, use_json_name)
        .read_struct(shape)
        .map_err(derr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::model;
    use gohttp::http::Header;

    fn err(status: u16, hdr: &[(&str, &str)], body: &str) -> OpError {
        let mut h = Header::new();
        for (k, v) in hdr {
            h.set(k, v);
        }
        json_error(
            model().expect("model"),
            "dynamodb",
            &OpResponse {
                status,
                header: &h,
                body: body.as_bytes(),
            },
            false,
        )
    }

    #[test]
    fn json_errors() {
        assert_eq!(
            err(400, &[], r#"{"__type":"com.amazon.coral.service#UnrecognizedClientException","message":"The security token included in the request is invalid."}"#)
                .to_text(),
            "api error UnrecognizedClientException: The security token included in the request is invalid."
        );
        assert_eq!(
            err(400, &[], r#"{"__type":"com.amazonaws.dynamodb.v20120810#ResourceNotFoundException","message":"Requested resource not found"}"#).to_text(),
            "ResourceNotFoundException: Requested resource not found"
        );
        assert_eq!(
            err(500, &[], "").to_text(),
            "api error UnknownError: UnknownError"
        );
        assert_eq!(
            err(500, &[], "<html>").to_text(),
            "deserialization failed, failed to decode response body, invalid character '<' looking for beginning of value"
        );
        assert_eq!(
            err(
                400,
                &[("X-Amzn-ErrorType", "ThrottlingException:http://x")],
                r#"{"Message":"slow"}"#
            )
            .to_text(),
            "ThrottlingException: slow"
        );
    }

    impl OpError {
        fn to_text(&self) -> String {
            match self {
                OpError::Go(g) => g.to_string(),
                OpError::Unsupported(u) => format!("unsupported: {u}"),
            }
        }
    }
}
