//! Port of `drivers/dynamo/dynamo.go` and `datasource/aws.go` (`AnalyzeDynamodb` after the URL
//! handling datasource-rs already did), over DynamoDB's JSON 1.0 HTTP API.

use std::rc::Rc;

use schema_rs::{
    Column, Constraint, Dict, Driver, DriverMeta, Error, Index, Result, Schema, Table,
};

use crate::awscfg::{self, ClientCfg};
use crate::client::{Client, OpError, OpRequest, OpResponse, Svc};
use crate::creds::Provider;
use crate::env::Env;
use crate::proto;
use crate::rt::Runtime;
use crate::schema::{self as smodel, Model};
use crate::sjson::{self, Val};

const TABLE_TYPE: &str = "BASIC TABLE";

/// Go `dynamo.Dynamodb`: a configured client.
pub struct Dynamodb {
    client: Client,
    model: &'static Model,
    rt: Runtime,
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
    analyze_dynamodb_with(region, schema_name, &Env::process(env), Runtime::system())
}

/// [`analyze_dynamodb`] with an explicit environment and runtime (tests: a fixed clock and
/// random source, as the Go probe).
pub fn analyze_dynamodb_with(
    region: &str,
    schema_name: &str,
    env: &Env,
    rt: Runtime,
) -> Result<Schema> {
    let d = Dynamodb::with_runtime(region, env, rt)?;
    let mut s = Schema::new();
    s.name = schema_name.to_string();
    d.analyze(&mut s)?;
    Ok(s)
}

impl Dynamodb {
    /// `config.LoadDefaultConfig(ctx, config.WithRegion(region))` + `AWS_ENDPOINT_URL` as
    /// `BaseEndpoint` + `dynamodb.NewFromConfig` + `dynamo.New`.
    pub fn new(region: &str, env: &Env) -> Result<Dynamodb> {
        Dynamodb::with_runtime(region, env, Runtime::system())
    }

    /// [`Dynamodb::new`] with an explicit runtime.
    pub fn with_runtime(region: &str, env: &Env, rt: Runtime) -> Result<Dynamodb> {
        let cfg = awscfg::load_default_config(region, env, &rt)?;
        Dynamodb::with_config(&cfg, rt)
    }

    /// A client for a resolved configuration.
    pub fn with_config(cfg: &ClientCfg, rt: Runtime) -> Result<Dynamodb> {
        // The models are compiled in (`awscore::schema`); they always load.
        let model = smodel::model().ok_or_else(|| Error::Go(smodel::BROKEN.to_string()))?;
        let creds = match &cfg.credentials {
            Some(spec) => Some(Rc::new(
                Provider::from_spec(spec, rt.now()).map_err(Error::from)?,
            )),
            None => None,
        };
        let client = Client::new(Svc::DynamoDB, cfg, creds, rt.now()).map_err(Error::from)?;
        Ok(Dynamodb { client, model, rt })
    }

    /// The runtime (tests read its log lines).
    pub fn runtime(&self) -> &Runtime {
        &self.rt
    }

    /// One DynamoDB API call (`DynamoDB_20120810.<op>`).
    fn call(&self, op: &'static str, body: String, resource_arn: Option<String>) -> Result<Val> {
        let req = OpRequest {
            op,
            method: "POST",
            path: "/".into(),
            query: Vec::new(),
            headers: vec![
                ("X-Amz-Target".into(), format!("DynamoDB_20120810.{op}")),
                ("Content-Type".into(), "application/x-amz-json-1.0".into()),
                ("Accept-Encoding".into(), "identity".into()),
            ],
            body: body.into_bytes(),
            anonymous: false,
            resource_arn,
            retry_codes: Vec::new(),
        };
        let model = self.model;
        let output = format!("com.amazonaws.dynamodb#{op}Output");
        let de = |r: &OpResponse<'_>| {
            if !(200..300).contains(&r.status) {
                return Err(proto::json_error(model, "dynamodb", r, false));
            }
            proto::json_output(model, &output, r.body, false)
        };
        self.client
            .invoke(&self.rt, &req, &de)
            .map_err(|e: OpError| Error::from(e))
    }

    /// Go `Analyze`.
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        s.driver = Some(info());
        let mut start: Option<String> = None;
        let mut tables = Vec::new();
        loop {
            let body = match &start {
                Some(t) => sjson::struct_of_strings(&[("ExclusiveStartTableName", t)]),
                None => "{}".to_string(),
            };
            let list = self.call("ListTables", body, None)?;
            for name in string_list(&list, "TableNames") {
                let name = name.unwrap_or_default();
                let body = sjson::struct_of_strings(&[("TableName", &name)]);
                let desc = self.call("DescribeTable", body, Some(name))?;
                // `*desc.Table.TableName` with a nil Table: Go's nil dereference (ADR-024).
                let Some(td) = desc.get("Table") else {
                    return Err(Error::Unsupported(godiag::crash::nil_dereference()));
                };
                tables.push(describe(td)?);
            }
            start = list.str("LastEvaluatedTableName").map(str::to_string);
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

/// A list of strings (`None`: a null element, Go's zero value "").
fn string_list(v: &Val, field: &str) -> Vec<Option<String>> {
    v.list(field)
        .unwrap_or_default()
        .iter()
        .map(|x| match x {
            Val::Str(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

/// A string member Go dereferences (`*x.Field`): absent panics in Go.
fn req_string(m: &Val, field: &str) -> Result<String> {
    m.str(field)
        .map(str::to_string)
        // Go dereferences the nil pointer: a crash (ADR-024).
        .ok_or_else(|| {
            let _ = field;
            Error::Unsupported(godiag::crash::nil_dereference())
        })
}

/// An enum member: `string(x.Field)`, "" when absent.
fn enum_string(m: &Val, field: &str) -> String {
    m.str(field).unwrap_or_default().to_string()
}

/// `types.KeySchemaElement` list.
fn key_schema(m: &Val) -> Result<Vec<(String, String)>> {
    m.list("KeySchema")
        .unwrap_or_default()
        .iter()
        .map(|k| Ok((req_string(k, "AttributeName")?, enum_string(k, "KeyType"))))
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
fn describe(td: &Val) -> Result<(Table, Vec<Column>)> {
    let name = req_string(td, "TableName")?;
    let mut columns = Vec::new();
    for ad in td.list("AttributeDefinitions").unwrap_or_default() {
        columns.push(Column {
            name: req_string(ad, "AttributeName")?,
            r#type: enum_string(ad, "AttributeType"),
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
        for idx in td.list(field).unwrap_or_default() {
            let ks = key_schema(idx)?;
            let projection = idx
                .get("Projection")
                .map(|p| enum_string(p, "ProjectionType"));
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

    fn td(json: &str) -> Val {
        let m = crate::schema::model().expect("model");
        let s = m
            .shape("com.amazonaws.dynamodb#TableDescription")
            .expect("shape");
        sjson::Deser::new(m, json.as_bytes(), false)
            .read_struct(s)
            .expect("deserialize")
    }

    #[test]
    fn describe_table() {
        let v = td(
            r#"{"TableName":"T","AttributeDefinitions":[{"AttributeName":"a","AttributeType":"S"},{"AttributeName":"b"}],
               "KeySchema":[{"AttributeName":"a","KeyType":"HASH"}],
               "GlobalSecondaryIndexes":[{"IndexName":"g","KeySchema":[{"AttributeName":"b","KeyType":"HASH"}]}],
               "LocalSecondaryIndexes":null}"#,
        );
        let (t, cols) = describe(&v).expect("describe");
        assert_eq!(t.name, "T");
        assert_eq!(cols[1].r#type, "");
        assert_eq!(t.constraints[0].r#type, "Partition key");
        assert_eq!(
            t.indexes[0].def,
            "GlobalSecondaryIndex { [{ AttributeName: \"b\", KeyType: \"HASH\" }], { ProjectionType: \"\" } }"
        );
        // A key schema of three elements gives no constraint (Go's switch has no default).
        let v = td(
            r#"{"TableName":"T","KeySchema":[{"AttributeName":"a"},{"AttributeName":"b"},{"AttributeName":"c"}]}"#,
        );
        assert!(describe(&v).expect("describe").0.constraints.is_empty());
        // Missing names are nil dereferences in Go.
        let v = td(r#"{"AttributeDefinitions":[]}"#);
        assert!(matches!(describe(&v), Err(Error::Unsupported(_))));
        let v = td(r#"{"TableName":"T","AttributeDefinitions":[null]}"#);
        assert!(matches!(describe(&v), Err(Error::Unsupported(_))));
    }
}
