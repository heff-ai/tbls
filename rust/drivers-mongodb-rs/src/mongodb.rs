//! Port of `drivers/mongodb/mongodb.go` and `datasource/mongo.go` (`AnalyzeMongodb` after the
//! URL checks datasource-rs already did).

use std::sync::Mutex;

use awscore::env::Env;
use schema_rs::{Column, Dict, Driver, DriverMeta, Error, Index, Result, Schema, Table};

use crate::bson::{Bson, Document, go_document_string, go_type_name, utf8};
use crate::client::{Client, Op};
use crate::readpref::ReadPref;
use crate::wire::CommandError;

/// `columnTypeSeparator`.
const COLUMN_TYPE_SEPARATOR: &str = ",";
/// MongoDB's NamespaceNotFound: `IndexView.List` returns an empty cursor for it.
const NAMESPACE_NOT_FOUND: i32 = 26;

/// Go `mongodb.Mongodb`: a connected client, the database name and the sampling options.
pub struct Mongodb {
    client: Mutex<Client>,
    db_name: String,
    sample_size: i64,
    multiple_field_type: bool,
}

/// What `datasource.AnalyzeMongodb` does once datasource-rs has parsed the URL
/// (`Analysis::Mongodb { uri, db_name, sample_size, multiple_field_type }`): connect, ping,
/// analyze, and disconnect (Go's deferred `client.Disconnect`, which ends the implicit
/// session). The schema keeps Go's empty name.
pub fn analyze_mongodb(
    uri: &str,
    db_name: &str,
    sample_size: i64,
    multiple_field_type: bool,
) -> Result<Schema> {
    analyze_mongodb_env(
        uri,
        db_name,
        sample_size,
        multiple_field_type,
        Env::process(&[]),
    )
}

/// [`analyze_mongodb`] with the environment the MONGODB-AWS credential providers read (Go's
/// `os.Getenv`): `Env::process(overlay)` for the process environment plus what earlier
/// `datasource` calls `os.Setenv` (cmd-rs keeps that overlay), `Env::with_base` in tests.
pub fn analyze_mongodb_env(
    uri: &str,
    db_name: &str,
    sample_size: i64,
    multiple_field_type: bool,
    env: Env,
) -> Result<Schema> {
    let client = Client::connect_env(uri, &crate::srv::Resolver::system(), env)?;
    let m = Mongodb::open_client(client, db_name, sample_size, multiple_field_type)?;
    let mut s = Schema::new();
    let r = m.analyze(&mut s);
    m.close();
    r.map(|()| s)
}

impl Mongodb {
    /// `mongo.Connect(ctx, options.Client().ApplyURI(uri))` + `client.Ping(ctx,
    /// readpref.Primary())` + `mongodb.New(...)`.
    pub fn open(
        uri: &str,
        db_name: &str,
        sample_size: i64,
        multiple_field_type: bool,
    ) -> Result<Mongodb> {
        Mongodb::open_client(
            Client::connect(uri)?,
            db_name,
            sample_size,
            multiple_field_type,
        )
    }

    /// [`Mongodb::open`] on a client made by the caller (e.g. with a test DNS resolver).
    pub fn open_client(
        mut client: Client,
        db_name: &str,
        sample_size: i64,
        multiple_field_type: bool,
    ) -> Result<Mongodb> {
        client.ping()?;
        Ok(Mongodb {
            client: Mutex::new(client),
            db_name: db_name.to_string(),
            sample_size,
            multiple_field_type,
        })
    }

    /// `client.Disconnect(ctx)`.
    pub fn close(&self) {
        if let Ok(mut c) = self.client.lock() {
            c.disconnect();
        }
    }

    fn with_client<T>(&self, f: impl FnOnce(&mut Client) -> Result<T>) -> Result<T> {
        let mut c = self
            .client
            .lock()
            .map_err(|_| Error::Unsupported("poisoned MongoDB client".to_string()))?;
        f(&mut c)
    }

    /// Go `Analyze`.
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        s.driver = Some(self.info()?);
        if self.db_name.is_empty() {
            // Operation.Execute validates the database name before sending anything.
            return Err(Error::Go("database name cannot be empty".to_string()));
        }
        let colls = self.with_client(|c| {
            let rp = c.read_preference().clone();
            let cmd = Document::new()
                .with("listCollections", Bson::Int32(1))
                .with("filter", Bson::Document(Document::new()))
                .with("cursor", Bson::Document(Document::new()));
            let op = Op {
                db: &self.db_name,
                cmd,
                select: ReadPref::primary(),
                wire_read_pref: Some(rp),
                read_concern: false,
            };
            c.cursor(op)?.map_err(|e| c.command_error(&e, true))
        })?;
        // cursor.All decodes every specification before the loop starts.
        let specs = colls
            .iter()
            .map(collection_spec)
            .collect::<Result<Vec<_>>>()?;
        let mut tables = Vec::new();
        for (name, typ) in specs {
            let indexes = self.list_indexes(&name)?;
            let estimated = self.estimated_document_count(&name)?;
            let mut columns = self.list_fields(&name)?;
            // sort.Slice by name (names are unique, so the unstable sort is deterministic).
            columns.sort_by(|a, b| a.name.cmp(&b.name));
            tables.push((
                Table {
                    name: format!("{}.{}", self.db_name, name),
                    r#type: typ,
                    comment: format!("Count of documents is {estimated}"),
                    indexes,
                    ..Table::default()
                },
                columns,
            ));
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

    fn estimated_document_count(&self, coll: &str) -> Result<i64> {
        self.with_client(|c| {
            let rp = c.read_preference().clone();
            let op = Op {
                db: &self.db_name,
                cmd: Document::new().with("count", Bson::String(coll.as_bytes().to_vec())),
                select: rp.clone(),
                wire_read_pref: Some(rp),
                read_concern: true,
            };
            let reply = c.run(op)?.0.map_err(|e| c.command_error(&e, true))?;
            // buildCountResult: "n" through AsInt64OK (int32, int64 or double).
            match reply.get("n") {
                Some(Bson::Int32(i)) => Ok(i64::from(*i)),
                Some(Bson::Int64(i)) => Ok(*i),
                Some(Bson::Double(f)) => Ok(*f as i64),
                _ => Err(Error::Unsupported(
                    "count reply without an integer n".to_string(),
                )),
            }
        })
    }

    /// Go `listFields`: `$sample` documents and infer the columns.
    fn list_fields(&self, coll: &str) -> Result<Vec<Column>> {
        let docs = self.with_client(|c| {
            let rp = c.read_preference().clone();
            let sample = Document::new().with(
                "$sample",
                Bson::Document(Document::new().with("size", Bson::Int64(self.sample_size))),
            );
            let cmd = Document::new()
                .with("aggregate", Bson::String(coll.as_bytes().to_vec()))
                .with(
                    "pipeline",
                    Bson::Array(Document::new().with("0", Bson::Document(sample))),
                )
                .with("cursor", Bson::Document(Document::new()));
            let op = Op {
                db: &self.db_name,
                cmd,
                select: rp.clone(),
                wire_read_pref: Some(rp),
                read_concern: true,
            };
            c.cursor(op)?.map_err(|e| c.command_error(&e, true))
        })?;
        infer_columns(&docs, self.multiple_field_type)
    }

    /// Go `listIndexes` (`collection.Indexes().ListSpecifications`).
    fn list_indexes(&self, coll: &str) -> Result<Vec<Index>> {
        let specs = self.with_client(|c| {
            let cmd = Document::new()
                .with("listIndexes", Bson::String(coll.as_bytes().to_vec()))
                .with("cursor", Bson::Document(Document::new()));
            let op = Op {
                db: &self.db_name,
                cmd,
                select: ReadPref::primary(),
                wire_read_pref: None,
                read_concern: false,
            };
            match c.cursor(op)? {
                Ok(d) => Ok(d),
                // mongo's isNamespaceNotFoundError: the code only.
                Err(CommandError {
                    code: NAMESPACE_NOT_FOUND,
                    ..
                }) => Ok(Vec::new()),
                Err(e) => Err(c.command_error(&e, true)),
            }
        })?;
        let mut indexes = Vec::new();
        for spec in &specs {
            let s = index_spec(spec)?;
            let unique = if s.unique == Some(true) {
                "Unique"
            } else {
                "Non-unique"
            };
            indexes.push(Index {
                name: s.name,
                def: go_document_string(&s.keys)?,
                comment: format!("{unique}, Version {}", s.version),
                ..Index::default()
            });
        }
        Ok(indexes)
    }

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        Ok(info())
    }
}

/// Go `Info` (needs no connection).
pub fn info() -> Driver {
    let mut dct = Dict::new();
    dct.merge([
        ("Column", "Attribute"),
        ("Columns", "Attributes"),
        ("Indexes", "Indexes"),
    ]);
    Driver {
        name: "mongodb".to_string(),
        database_version: String::new(),
        meta: Some(DriverMeta {
            dict: Some(dct),
            ..DriverMeta::default()
        }),
    }
}

/// The column inference of Go `listFields` over the sampled documents, in the order the
/// server returned them: a column per key in order of first appearance, typed by its first
/// value (or, with `multipleFieldType`, every type seen, sorted and joined by ","), with
/// occurrences and percents over the sample.
pub fn infer_columns(docs: &[Document], multiple_field_type: bool) -> Result<Vec<Column>> {
    let mut columns: Vec<Column> = Vec::new();
    let mut total = 0.0f64;
    let mut occurrences: Vec<(String, f64)> = Vec::new();
    for doc in docs {
        total += 1.0;
        for (key, value) in &doc.0 {
            let key = utf8(key, "a field name")?;
            let value_type = go_type_name(value);
            match occurrences.iter_mut().find(|(k, _)| *k == key) {
                Some((_, n)) => *n += 1.0,
                None => occurrences.push((key.clone(), 1.0)),
            }
            if !columns.iter().any(|c| c.name == key) {
                columns.push(Column {
                    name: key.clone(),
                    r#type: value_type.to_string(),
                    nullable: false,
                    ..Column::default()
                });
            }
            if multiple_field_type {
                add_column_type(&mut columns, &key, value_type);
            }
        }
    }
    for col in &mut columns {
        let stat = occurrences
            .iter()
            .find(|(k, _)| *k == col.name)
            .map(|(_, n)| *n)
            .ok_or_else(|| Error::Go(format!("not able find {} in occurancies", col.name)))?;
        col.occurrences = Some(stat as i32);
        col.percents = Some(stat / total * 100.0);
    }
    Ok(columns)
}

/// Go `addColumnType`: append the type, sort, drop duplicates, join with ",".
fn add_column_type(columns: &mut [Column], name: &str, value_type: &str) {
    for c in columns.iter_mut().filter(|c| c.name == name) {
        let mut types: Vec<String> = c
            .r#type
            .split(COLUMN_TYPE_SEPARATOR)
            .map(str::to_string)
            .collect();
        types.push(value_type.to_string());
        types.sort();
        types.dedup();
        c.r#type = types.join(COLUMN_TYPE_SEPARATOR);
    }
}

/// `CollectionSpecification` decoding: name and type ("collection" when empty).
fn collection_spec(d: &Document) -> Result<(String, String)> {
    let name = match d.get_last("name") {
        Some(Bson::String(s)) => utf8(s, "a collection name")?,
        _ => {
            return Err(Error::Unsupported(
                "a listCollections entry without a string name".to_string(),
            ));
        }
    };
    let typ = match d.get_last("type") {
        None | Some(Bson::Null) => String::new(),
        Some(Bson::String(s)) => utf8(s, "a collection type")?,
        _ => {
            return Err(Error::Unsupported(
                "a listCollections entry with a non-string type".to_string(),
            ));
        }
    };
    if let Some(v) = d.get_last("idIndex") {
        match v {
            Bson::Document(idx) => {
                index_spec(idx)?;
            }
            Bson::Null => {}
            _ => {
                return Err(Error::Unsupported(
                    "a listCollections entry with an odd idIndex".to_string(),
                ));
            }
        }
    }
    let typ = if typ.is_empty() {
        "collection".to_string()
    } else {
        typ
    };
    Ok((name, typ))
}

struct IndexSpec {
    name: String,
    keys: Document,
    version: i32,
    unique: Option<bool>,
}

fn decode_failure(field: &str) -> Error {
    Error::Unsupported(format!(
        "an index specification whose {field} Go's BSON decoder would reject or treat specially"
    ))
}

/// The default int decoder (`intDecodeType`) into an int32.
fn go_int32(v: &Bson, field: &str) -> Result<i32> {
    let i = match v {
        Bson::Int32(i) => i64::from(*i),
        Bson::Int64(i) => *i,
        Bson::Double(f) => {
            if f.floor() != *f || *f > i64::MAX as f64 || f.is_nan() {
                return Err(decode_failure(field));
            }
            *f as i64
        }
        Bson::Boolean(b) => i64::from(*b),
        Bson::Null | Bson::Undefined => 0,
        _ => return Err(decode_failure(field)),
    };
    i32::try_from(i).map_err(|_| decode_failure(field))
}

/// The default `*bool` decoder: null/undefined give nil, numbers compare with zero.
fn go_opt_bool(v: Option<&Bson>, field: &str) -> Result<Option<bool>> {
    Ok(match v {
        None | Some(Bson::Null) | Some(Bson::Undefined) => None,
        Some(Bson::Boolean(b)) => Some(*b),
        Some(Bson::Int32(i)) => Some(*i != 0),
        Some(Bson::Int64(i)) => Some(*i != 0),
        Some(Bson::Double(f)) => Some(*f != 0.0),
        Some(_) => return Err(decode_failure(field)),
    })
}

/// `IndexSpecification.UnmarshalBSON` (`unmarshalIndexSpecification`).
fn index_spec(d: &Document) -> Result<IndexSpec> {
    let name = match d.get_last("name") {
        Some(Bson::String(s)) => utf8(s, "an index name")?,
        _ => return Err(decode_failure("name")),
    };
    match d.get_last("ns") {
        None | Some(Bson::String(_)) | Some(Bson::Null) => {}
        _ => return Err(decode_failure("ns")),
    }
    let keys = match d.get_last("key") {
        Some(Bson::Document(k)) => k.clone(),
        _ => return Err(decode_failure("key")),
    };
    let version = match d.get_last("v") {
        None => 0,
        Some(v) => go_int32(v, "v")?,
    };
    match d.get_last("expireAfterSeconds") {
        None | Some(Bson::Null) | Some(Bson::Undefined) => {}
        Some(v) => {
            go_int32(v, "expireAfterSeconds")?;
        }
    }
    go_opt_bool(d.get_last("sparse"), "sparse")?;
    go_opt_bool(d.get_last("clustered"), "clustered")?;
    let unique = go_opt_bool(d.get_last("unique"), "unique")?;
    Ok(IndexSpec {
        name,
        keys,
        version,
        unique,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(pairs: &[(&str, Bson)]) -> Document {
        let mut d = Document::new();
        for (k, v) in pairs {
            d.push(k, v.clone());
        }
        d
    }

    #[test]
    fn first_value_types_the_column() {
        let docs = vec![
            doc(&[("_id", Bson::Int32(1)), ("v", Bson::String(b"a".to_vec()))]),
            doc(&[
                ("_id", Bson::Int32(2)),
                ("v", Bson::Int64(1)),
                ("w", Bson::Null),
            ]),
        ];
        let cols = infer_columns(&docs, false).unwrap();
        let got: Vec<_> = cols
            .iter()
            .map(|c| {
                (
                    c.name.as_str(),
                    c.r#type.as_str(),
                    c.occurrences,
                    c.percents,
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("_id", "int32", Some(2), Some(100.0)),
                ("v", "string", Some(2), Some(100.0)),
                ("w", "<nil>", Some(1), Some(50.0)),
            ]
        );
        // The other order gives the other type (Go depends on $sample's random order too).
        let rev: Vec<_> = docs.into_iter().rev().collect();
        let cols = infer_columns(&rev, false).unwrap();
        assert_eq!(cols[1].r#type, "int64");
    }

    #[test]
    fn multiple_field_type_sorts_and_dedups() {
        let docs = vec![
            doc(&[("v", Bson::String(b"a".to_vec()))]),
            doc(&[("v", Bson::Int64(1))]),
            doc(&[("v", Bson::Array(Document::new()))]),
            doc(&[("v", Bson::String(b"b".to_vec()))]),
            doc(&[("x", Bson::Double(1.0))]),
        ];
        let cols = infer_columns(&docs, true).unwrap();
        assert_eq!(cols[0].r#type, "array,int64,string");
        assert_eq!(cols[0].percents, Some(4.0 / 5.0 * 100.0));
        assert_eq!(cols[1].r#type, "float64");
        assert_eq!(cols[1].percents, Some(1.0 / 5.0 * 100.0));
    }

    #[test]
    fn duplicate_keys_count_twice() {
        let docs = vec![doc(&[("a", Bson::Int32(1)), ("a", Bson::Int64(1))])];
        let cols = infer_columns(&docs, true).unwrap();
        assert_eq!(cols.len(), 1);
        assert_eq!(cols[0].occurrences, Some(2));
        assert_eq!(cols[0].percents, Some(200.0));
        assert_eq!(cols[0].r#type, "int32,int64");
    }

    #[test]
    fn index_spec_decoding() {
        let base = |extra: &[(&str, Bson)]| {
            let mut d = doc(&[
                ("v", Bson::Int32(2)),
                ("key", Bson::Document(doc(&[("a", Bson::Double(1.0))]))),
                ("name", Bson::String(b"a_1".to_vec())),
            ]);
            for (k, v) in extra {
                d.push(k, v.clone());
            }
            d
        };
        assert_eq!(index_spec(&base(&[])).unwrap().unique, None);
        assert_eq!(
            index_spec(&base(&[("unique", Bson::Int32(1))]))
                .unwrap()
                .unique,
            Some(true)
        );
        assert_eq!(
            index_spec(&base(&[("unique", Bson::Double(0.0))]))
                .unwrap()
                .unique,
            Some(false)
        );
        assert_eq!(
            index_spec(&base(&[("unique", Bson::Null)])).unwrap().unique,
            None
        );
        assert!(index_spec(&base(&[("unique", Bson::String(b"y".to_vec()))])).is_err());
        assert!(index_spec(&base(&[("expireAfterSeconds", Bson::Double(1.5))])).is_err());
        assert!(index_spec(&base(&[("expireAfterSeconds", Bson::Int64(1 << 40))])).is_err());
        assert!(index_spec(&base(&[("expireAfterSeconds", Bson::Double(60.0))])).is_ok());
        let mut d = base(&[]);
        d.0[0].1 = Bson::Double(1.0);
        assert_eq!(index_spec(&d).unwrap().version, 1);
    }

    #[test]
    fn collection_type_defaults() {
        let d = doc(&[("name", Bson::String(b"c".to_vec()))]);
        assert_eq!(
            collection_spec(&d).unwrap(),
            ("c".to_string(), "collection".to_string())
        );
        let d = doc(&[
            ("name", Bson::String(b"v".to_vec())),
            ("type", Bson::String(b"view".to_vec())),
        ]);
        assert_eq!(collection_spec(&d).unwrap().1, "view");
    }
}
