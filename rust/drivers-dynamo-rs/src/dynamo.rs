//! Port of `drivers/dynamo/dynamo.go` and `datasource/aws.go` (`AnalyzeDynamodb` after the URL
//! handling datasource-rs already did), over DynamoDB's JSON 1.0 HTTP API.

use std::time::{SystemTime, UNIX_EPOCH};

use schema_rs::{
    Column, Constraint, Dict, Driver, DriverMeta, Error, Index, Result, Schema, Table,
};
use serde_json::{Map, Value};

use crate::config::{self, Config, Env};
use crate::http;
use crate::sigv4;

const TABLE_TYPE: &str = "BASIC TABLE";

/// Go `dynamo.Dynamodb`: a configured client.
pub struct Dynamodb {
    cfg: Config,
}

/// What `datasource.AnalyzeDynamodb` does once datasource-rs has parsed the URL
/// (`Analysis::Dynamodb { region, schema_name, env }`): apply `env` (Go's `os.Setenv` of the
/// `aws_*` parameter) over the process environment, load the configuration, set the schema
/// name and analyze.
pub fn analyze_dynamodb(
    region: &str,
    schema_name: &str,
    env: &[(String, String)],
) -> Result<Schema> {
    let d = Dynamodb::new(region, &Env::process(env))?;
    let mut s = Schema::new();
    s.name = schema_name.to_string();
    d.analyze(&mut s)?;
    Ok(s)
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

impl Dynamodb {
    /// `config.LoadDefaultConfig(ctx, config.WithRegion(region))` + `AWS_ENDPOINT_URL` as
    /// `BaseEndpoint` + `dynamodb.NewFromConfig` + `dynamo.New`.
    pub fn new(region: &str, env: &Env) -> Result<Dynamodb> {
        Ok(Dynamodb {
            cfg: config::load(region, env)?,
        })
    }

    /// A client for an explicit configuration.
    pub fn with_config(cfg: Config) -> Dynamodb {
        Dynamodb { cfg }
    }

    /// One DynamoDB API call (`DynamoDB_20120810.<op>`). Any failure is Unsupported: Go's
    /// error text holds the response's random request id (`RequestID: ...`) or retry details.
    fn call(&self, op: &str, body: &Value) -> Result<Map<String, Value>> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| unsupported(format!("encoding the {op} request: {e}")))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| unsupported("system clock before 1970"))?
            .as_secs();
        let amz_date = sigv4::amz_date(now);
        let mut headers = vec![
            ("Content-Length".to_string(), payload.len().to_string()),
            (
                "Content-Type".to_string(),
                "application/x-amz-json-1.0".to_string(),
            ),
            ("Host".to_string(), self.cfg.endpoint.authority.clone()),
            ("X-Amz-Date".to_string(), amz_date.clone()),
            (
                "X-Amz-Target".to_string(),
                format!("DynamoDB_20120810.{op}"),
            ),
        ];
        if let Some(t) = &self.cfg.credentials.session_token {
            headers.push(("X-Amz-Security-Token".to_string(), t.clone()));
        }
        let auth = sigv4::authorization(
            &self.cfg.credentials,
            &self.cfg.region,
            "dynamodb",
            &amz_date,
            "POST",
            "/",
            "",
            &headers,
            &sigv4::payload_hash(&payload),
        );
        headers.push(("Authorization".to_string(), auth));
        headers.push(("Accept-Encoding".to_string(), "identity".to_string()));
        headers.push((
            "User-Agent".to_string(),
            "tbls-rs drivers-dynamo-rs".to_string(),
        ));
        let resp = http::post(&self.cfg.endpoint, &headers, &payload)?;
        if resp.status != 200 {
            return Err(unsupported(format!(
                "DynamoDB {op} answered HTTP {} ({}); Go's error text holds the random request id",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )));
        }
        if let Some(crc) = resp.header("X-Amz-Crc32") {
            // The dynamodb client validates the checksum (a mismatch is retried, then fails).
            if crc.parse::<u32>().ok() != Some(http::crc32(&resp.body)) {
                return Err(unsupported(format!("DynamoDB {op}: CRC32 mismatch")));
            }
        }
        match serde_json::from_slice(&resp.body) {
            Ok(Value::Object(m)) => Ok(m),
            _ => Err(unsupported(format!(
                "DynamoDB {op}: response is not a JSON object"
            ))),
        }
    }

    /// Go `Analyze`.
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        s.driver = Some(info());
        let mut start: Option<String> = None;
        let mut tables = Vec::new();
        loop {
            let mut input = Map::new();
            if let Some(t) = &start {
                input.insert(
                    "ExclusiveStartTableName".to_string(),
                    Value::String(t.clone()),
                );
            }
            let list = self.call("ListTables", &Value::Object(input))?;
            for name in string_list(&list, "TableNames")? {
                let mut req = Map::new();
                req.insert("TableName".to_string(), Value::String(name));
                let desc = self.call("DescribeTable", &Value::Object(req))?;
                let Some(td) = object(&desc, "Table")? else {
                    return Err(unsupported(
                        "DescribeTable without Table (Go dereferences nil)",
                    ));
                };
                tables.push(describe(td)?);
            }
            start = opt_string(&list, "LastEvaluatedTableName")?;
            if start.is_none() {
                break;
            }
        }
        s.tables.clear();
        for (t, columns) in tables {
            let id = s.push_table(t);
            for c in columns {
                s.push_column(id, c);
            }
        }
        Ok(())
    }

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        Ok(info())
    }
}

/// Go `Info` (needs no client).
pub fn info() -> Driver {
    let mut dct = Dict::new();
    dct.merge([
        ("Column", "Attribute"),
        ("Columns", "Attributes"),
        ("Constraints", "Primary Key"),
        ("Indexes", "Secondary Indexes"),
    ]);
    Driver {
        name: "dynamodb".to_string(),
        database_version: String::new(),
        meta: Some(DriverMeta {
            dict: Some(dct),
            ..DriverMeta::default()
        }),
    }
}

fn type_mismatch(field: &str) -> Error {
    unsupported(format!(
        "DynamoDB response field {field} has an unexpected JSON type (the Go SDK fails to deserialize)"
    ))
}

/// A string member (JSON null or absent: `None`, like a nil `*string`).
fn opt_string(m: &Map<String, Value>, field: &str) -> Result<Option<String>> {
    match m.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(type_mismatch(field)),
    }
}

/// A string member Go dereferences (`*x.Field`): absent panics in Go.
fn req_string(m: &Map<String, Value>, field: &str) -> Result<String> {
    opt_string(m, field)?
        .ok_or_else(|| unsupported(format!("{field} missing (Go dereferences a nil pointer)")))
}

/// An enum member: `string(x.Field)`, "" when absent.
fn enum_string(m: &Map<String, Value>, field: &str) -> Result<String> {
    Ok(opt_string(m, field)?.unwrap_or_default())
}

fn object<'a>(m: &'a Map<String, Value>, field: &str) -> Result<Option<&'a Map<String, Value>>> {
    match m.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => Err(type_mismatch(field)),
    }
}

fn objects<'a>(m: &'a Map<String, Value>, field: &str) -> Result<Vec<&'a Map<String, Value>>> {
    match m.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| match v {
                Value::Object(o) => Ok(o),
                _ => Err(type_mismatch(field)),
            })
            .collect(),
        Some(_) => Err(type_mismatch(field)),
    }
}

fn string_list(m: &Map<String, Value>, field: &str) -> Result<Vec<String>> {
    match m.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                // A null list element becomes "" in Go's []string; Go then sends an empty
                // TableName and fails with a request-id error.
                _ => Err(type_mismatch(field)),
            })
            .collect(),
        Some(_) => Err(type_mismatch(field)),
    }
}

/// `types.KeySchemaElement` list.
fn key_schema(m: &Map<String, Value>) -> Result<Vec<(String, String)>> {
    objects(m, "KeySchema")?
        .into_iter()
        .map(|k| Ok((req_string(k, "AttributeName")?, enum_string(k, "KeyType")?)))
        .collect()
}

/// Go `formatKeySchema`.
pub fn format_key_schema(ks: &[(String, String)]) -> String {
    if ks.is_empty() {
        return "[]".to_string();
    }
    let parts: Vec<String> = ks
        .iter()
        .map(|(n, t)| format!("{{ AttributeName: \"{n}\", KeyType: \"{t}\" }}"))
        .collect();
    format!("[{}]", parts.join(" "))
}

/// Go `formatProjection` (`None` is a nil `*types.Projection`).
pub fn format_projection(projection_type: Option<&str>) -> String {
    format!(
        "{{ ProjectionType: \"{}\" }}",
        projection_type.unwrap_or_default()
    )
}

/// One `DescribeTable` result: `listColumns`, `listConstraints`, `listIndexes`.
fn describe(td: &Map<String, Value>) -> Result<(Table, Vec<Column>)> {
    let name = req_string(td, "TableName")?;
    let mut columns = Vec::new();
    for ad in objects(td, "AttributeDefinitions")? {
        columns.push(Column {
            name: req_string(ad, "AttributeName")?,
            r#type: enum_string(ad, "AttributeType")?,
            nullable: false,
            ..Column::default()
        });
    }
    let ks = key_schema(td)?;
    let mut constraints = Vec::new();
    let typ = match ks.len() {
        2 => Some("Partition key and sort key"),
        1 => Some("Partition key"),
        _ => None,
    };
    if let Some(typ) = typ {
        constraints.push(Constraint {
            name: "Primary Key".to_string(),
            r#type: typ.to_string(),
            def: format_key_schema(&ks),
            columns: ks.iter().map(|(n, _)| n.clone()).collect(),
            ..Constraint::default()
        });
    }
    let mut indexes = Vec::new();
    for (field, kind) in [
        ("LocalSecondaryIndexes", "LocalSecondaryIndex"),
        ("GlobalSecondaryIndexes", "GlobalSecondaryIndex"),
    ] {
        for idx in objects(td, field)? {
            let ks = key_schema(idx)?;
            let projection = match object(idx, "Projection")? {
                None => None,
                Some(p) => Some(enum_string(p, "ProjectionType")?),
            };
            let def = format!(
                "{kind} {{ {}, {} }}",
                format_key_schema(&ks),
                format_projection(projection.as_deref())
            );
            indexes.push(Index {
                name: req_string(idx, "IndexName")?,
                def,
                ..Index::default()
            });
        }
    }
    Ok((
        Table {
            name,
            r#type: TABLE_TYPE.to_string(),
            constraints,
            indexes,
            ..Table::default()
        },
        columns,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_like_go() {
        assert_eq!(format_key_schema(&[]), "[]");
        assert_eq!(
            format_key_schema(&[
                ("Id".into(), "HASH".into()),
                ("PostedBy".into(), "RANGE".into())
            ]),
            "[{ AttributeName: \"Id\", KeyType: \"HASH\" } { AttributeName: \"PostedBy\", KeyType: \"RANGE\" }]"
        );
        assert_eq!(format_projection(None), "{ ProjectionType: \"\" }");
        assert_eq!(
            format_projection(Some("KEYS_ONLY")),
            "{ ProjectionType: \"KEYS_ONLY\" }"
        );
    }

    #[test]
    fn describe_table() {
        let v: Value = serde_json::from_str(
            r#"{"TableName":"T","AttributeDefinitions":[{"AttributeName":"a","AttributeType":"S"},{"AttributeName":"b"}],
               "KeySchema":[{"AttributeName":"a","KeyType":"HASH"}],
               "GlobalSecondaryIndexes":[{"IndexName":"g","KeySchema":[{"AttributeName":"b","KeyType":"HASH"}]}],
               "LocalSecondaryIndexes":null}"#,
        )
        .unwrap();
        let Value::Object(m) = v else { panic!() };
        let (t, cols) = describe(&m).unwrap();
        assert_eq!(t.name, "T");
        assert_eq!(cols[1].r#type, "");
        assert_eq!(t.constraints[0].r#type, "Partition key");
        assert_eq!(
            t.indexes[0].def,
            "GlobalSecondaryIndex { [{ AttributeName: \"b\", KeyType: \"HASH\" }], { ProjectionType: \"\" } }"
        );
        // A key schema of three elements gives no constraint (Go's switch has no default).
        let v: Value = serde_json::from_str(
            r#"{"TableName":"T","KeySchema":[{"AttributeName":"a"},{"AttributeName":"b"},{"AttributeName":"c"}]}"#,
        )
        .unwrap();
        let Value::Object(m) = v else { panic!() };
        assert!(describe(&m).unwrap().0.constraints.is_empty());
        // Missing names are nil dereferences in Go.
        let v: Value = serde_json::from_str(r#"{"AttributeDefinitions":[]}"#).unwrap();
        let Value::Object(m) = v else { panic!() };
        assert!(matches!(describe(&m), Err(Error::Unsupported(_))));
    }
}
