//! encoding/json's view of the JSON objects MSAL and azidentity decode into structs: member
//! lookup (exact name, else case-insensitive, the last member of a name wins), the zero value
//! for absent and `null` members, and the error of a member of another JSON type
//! (`json: cannot unmarshal <kind> into Go struct field <Type>.<name> of type <type>`, the
//! first one in document order). Syntax errors are Go's texts (`crates/gojson`).

use serde_json::{Map, Value};

/// The JSON kind word of an `UnmarshalTypeError`.
pub(crate) fn kind_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// `json.Unmarshal` of `data` into a struct: the object, `None` for `null`, or Go's error.
pub(crate) fn object(data: &[u8], type_name: &str) -> Result<Option<Map<String, Value>>, String> {
    gojson::check_valid(data)?;
    match serde_json::from_slice::<Value>(data) {
        Ok(Value::Object(m)) => Ok(Some(m)),
        Ok(Value::Null) => Ok(None),
        Ok(v) => Err(format!(
            "json: cannot unmarshal {} into Go value of type {type_name}",
            kind_name(&v)
        )),
        // check_valid accepted it: serde_json limits (nesting) only.
        Err(e) => Err(e.to_string()),
    }
}

/// The member of a struct field named `name` (`json:"name"`).
pub(crate) fn member<'a>(m: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(v) = m.get(name) {
        return Some(v);
    }
    let mut found = None;
    for (k, v) in m {
        if crate::gostr::equal_fold_ascii(k, name) || k.eq_ignore_ascii_case(name) {
            found = Some(v);
        }
    }
    found
}

/// A `string` field.
pub(crate) fn string(m: &Map<String, Value>, ty: &str, name: &str) -> Result<String, String> {
    match member(m, name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v) => Err(type_error(v, ty, name, "string")),
    }
}

/// An `int64` field.
pub(crate) fn int64(m: &Map<String, Value>, ty: &str, name: &str) -> Result<i64, String> {
    match member(m, name) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) if n.is_i64() => Ok(n.as_i64().unwrap_or(0)),
        Some(v) => Err(type_error(v, ty, name, "int64")),
    }
}

/// A `[]string` field (`nil` for absent and `null`).
pub(crate) fn strings(m: &Map<String, Value>, ty: &str, name: &str) -> Result<Vec<String>, String> {
    match member(m, name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for (i, x) in a.iter().enumerate() {
                match x {
                    Value::String(s) => out.push(s.clone()),
                    Value::Null => out.push(String::new()),
                    v => {
                        return Err(format!(
                            "json: cannot unmarshal {} into Go struct field {ty}.{name}.{i} of type string",
                            kind_name(v)
                        ));
                    }
                }
            }
            Ok(out)
        }
        Some(v) => Err(type_error(v, ty, name, "[]string")),
    }
}

pub(crate) fn type_error(v: &Value, ty: &str, name: &str, go_type: &str) -> String {
    format!(
        "json: cannot unmarshal {} into Go struct field {ty}.{name} of type {go_type}",
        kind_name(v)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields() {
        let m = object(br#"{"A":"x","b":1,"c":null}"#, "T")
            .ok()
            .flatten()
            .unwrap_or_default();
        assert_eq!(string(&m, "T", "a").as_deref(), Ok("x"));
        assert_eq!(int64(&m, "T", "b"), Ok(1));
        assert_eq!(string(&m, "T", "c").as_deref(), Ok(""));
        assert_eq!(
            string(&m, "T", "b"),
            Err("json: cannot unmarshal number into Go struct field T.b of type string".into())
        );
        assert!(object(b"[1]", "T").is_err());
        assert_eq!(object(b"null", "T"), Ok(None));
    }
}
