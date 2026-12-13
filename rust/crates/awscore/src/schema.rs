//! The smithy schemas of the operations this crate calls (DynamoDB `ListTables` /
//! `DescribeTable` / `DescribeEndpoints`, STS `AssumeRole` / `AssumeRoleWithWebIdentity`, SSO
//! `GetRoleCredentials`, SSO OIDC `CreateToken`, and every modeled error of those services),
//! dumped from the Go SDK's generated schema values (`data/schemas.json`, see
//! `drivers-dynamo-rs/tests/fixtures/README.md`). The deserializers walk them as the generated Go code does.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Blob,
    Boolean,
    String,
    Timestamp,
    Byte,
    Short,
    Integer,
    Long,
    Float,
    Double,
    Document,
    BigDecimal,
    BigInteger,
    Enum,
    IntEnum,
    List,
    Map,
    Structure,
    Union,
}

#[derive(Debug, Clone, Default)]
pub struct Traits {
    pub error: Option<String>,
    pub http_error: Option<u16>,
    pub http_header: Option<String>,
    pub http_query: Option<String>,
    pub aws_query_error: Option<(String, u16)>,
    pub timestamp_format: Option<String>,
    pub json_name: Option<String>,
    pub xml_name: Option<String>,
    pub xml_flattened: bool,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub target: String,
    pub traits: Traits,
}

#[derive(Debug, Clone)]
pub struct Shape {
    pub id: String,
    pub ty: Ty,
    pub traits: Traits,
    pub members: Vec<Member>,
}

impl Shape {
    pub fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.name == name)
    }
}

pub struct Model {
    pub shapes: HashMap<String, Shape>,
    /// Service -> modeled error shape ids.
    pub errors: HashMap<String, Vec<String>>,
}

fn ty_of(s: &str) -> Option<Ty> {
    Some(match s {
        "blob" => Ty::Blob,
        "boolean" => Ty::Boolean,
        "string" => Ty::String,
        "timestamp" => Ty::Timestamp,
        "byte" => Ty::Byte,
        "short" => Ty::Short,
        "integer" => Ty::Integer,
        "long" => Ty::Long,
        "float" => Ty::Float,
        "double" => Ty::Double,
        "document" => Ty::Document,
        "bigDecimal" => Ty::BigDecimal,
        "bigInteger" => Ty::BigInteger,
        "enum" => Ty::Enum,
        "intEnum" => Ty::IntEnum,
        "list" | "set" => Ty::List,
        "map" => Ty::Map,
        "structure" => Ty::Structure,
        "union" => Ty::Union,
        _ => return None,
    })
}

fn traits_of(v: Option<&Value>) -> Traits {
    let mut t = Traits::default();
    let Some(Value::Object(m)) = v else {
        return t;
    };
    let s = |k: &str| m.get(k).and_then(Value::as_str).map(str::to_string);
    t.error = s("error");
    t.http_error = m
        .get("httpError")
        .and_then(Value::as_u64)
        .and_then(|c| u16::try_from(c).ok());
    t.http_header = s("httpHeader");
    t.http_query = s("httpQuery");
    t.timestamp_format = s("timestampFormat");
    t.json_name = s("jsonName");
    t.xml_name = s("xmlName");
    t.xml_flattened = m.get("xmlFlattened").is_some();
    if let Some(Value::Array(a)) = m.get("awsQueryError")
        && let (Some(code), Some(status)) = (
            a.first().and_then(Value::as_str),
            a.get(1).and_then(Value::as_u64),
        )
    {
        t.aws_query_error = Some((code.to_string(), u16::try_from(status).unwrap_or(0)));
    }
    t
}

fn load() -> Option<Model> {
    let v: Value = serde_json::from_str(include_str!("data/schemas.json")).ok()?;
    let mut shapes = HashMap::new();
    for (id, s) in v.get("shapes")?.as_object()? {
        let ty = ty_of(s.get("type")?.as_str()?)?;
        let mut members = Vec::new();
        if let Some(Value::Array(ms)) = s.get("members") {
            for m in ms {
                members.push(Member {
                    name: m.get("name")?.as_str()?.to_string(),
                    target: m.get("target")?.as_str()?.to_string(),
                    traits: traits_of(m.get("traits")),
                });
            }
        }
        shapes.insert(
            id.clone(),
            Shape {
                id: id.clone(),
                ty,
                traits: traits_of(s.get("traits")),
                members,
            },
        );
    }
    let mut errors = HashMap::new();
    for (svc, ids) in v.get("errors")?.as_object()? {
        let ids = ids
            .as_array()?
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        errors.insert(svc.clone(), ids);
    }
    Some(Model { shapes, errors })
}

/// The internal error for embedded model data that does not load (unreachable: the data is
/// compiled in and covered by the tests).
pub const BROKEN: &str = "internal error: the embedded AWS service models did not load";

/// [`BROKEN`] without its prefix, for `client::internal`.
pub const MODELS_MISSING: &str = "the embedded AWS service models did not load";

/// The embedded model (`None` only if the embedded data is broken).
pub fn model() -> Option<&'static Model> {
    static M: OnceLock<Option<Model>> = OnceLock::new();
    M.get_or_init(load).as_ref()
}

impl Model {
    pub fn shape(&self, id: &str) -> Option<&Shape> {
        self.shapes.get(id)
    }

    /// `TypeRegistry.DeserializableError(code)`: an exact shape id, else the first entry
    /// whose short name (after `#`) is `code` (Go iterates a map; ids are unique per name).
    pub fn error_shape(&self, service: &str, code: &str) -> Option<&Shape> {
        let ids = self.errors.get(service)?;
        if let Some(id) = ids.iter().find(|id| id.as_str() == code) {
            return self.shapes.get(id);
        }
        ids.iter()
            .find(|id| id.split_once('#').is_some_and(|(_, n)| n == code))
            .and_then(|id| self.shapes.get(id))
    }

    /// awsQuery `resolveError`: by id/short name, else by `awsQueryError` code.
    pub fn query_error_shape(&self, service: &str, code: &str) -> Option<&Shape> {
        if let Some(s) = self.error_shape(service, code) {
            return Some(s);
        }
        let ids = self.errors.get(service)?;
        ids.iter().filter_map(|id| self.shapes.get(id)).find(|s| {
            s.traits
                .aws_query_error
                .as_ref()
                .is_some_and(|(c, _)| c == code)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads() {
        let m = model().expect("model");
        let s = m
            .shape("com.amazonaws.dynamodb#ListTablesOutput")
            .expect("shape");
        assert_eq!(s.ty, Ty::Structure);
        assert!(s.member("TableNames").is_some());
        assert!(
            m.error_shape("dynamodb", "ResourceNotFoundException")
                .is_some()
        );
        assert!(m.error_shape("dynamodb", "Nope").is_none());
    }
}
