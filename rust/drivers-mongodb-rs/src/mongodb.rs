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
        // A poisoned lock means an earlier call panicked, which this crate never does;
        // the client state is still usable.
        let mut c = self.client.lock().unwrap_or_else(|p| p.into_inner());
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
                cmd: Document::new().with("count", crate::bson::go_str(coll)),
                select: rp.clone(),
                wire_read_pref: Some(rp),
                read_concern: true,
            };
            let reply = c.run(op)?.0.map_err(|e| c.command_error(&e, true))?;
            count_result(&reply)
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
                .with("aggregate", crate::bson::go_str(coll))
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
                .with("listIndexes", crate::bson::go_str(coll))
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
                def: s.def,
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

/// The struct codec's field lookup: the key as it is, else `strings.ToLower(key)` (so
/// `NAME` fills `name`, but nothing matches `idIndex` or `readOnly` case-insensitively).
fn field_of(key: &[u8], fields: &[&'static str]) -> Option<&'static str> {
    if let Some(f) = fields.iter().find(|f| f.as_bytes() == key) {
        return Some(f);
    }
    let lower = datasource_rs::gocase::to_lower(&String::from_utf8_lossy(key));
    fields.iter().find(|f| **f == lower).copied()
}

/// A field decoding failure (`DecodeError`): `error decoding key a.b: <cause>`.
fn key_error(path: &str, e: &str) -> Error {
    Error::Go(crate::bson::godecode::key_error(path, e))
}

/// A `string` field.
fn string_field(v: &Bson, path: &str) -> Result<String> {
    let b = crate::bson::godecode::string(v).map_err(|e| key_error(path, &e))?;
    utf8(&b, path)
}

/// `CollectionSpecification.UnmarshalBSON` (`unmarshalCollectionSpecification`): every
/// element in order, missing fields zero (an entry without a name is the collection ""),
/// Go's decoding errors.
fn collection_spec(d: &Document) -> Result<(String, String)> {
    const FIELDS: &[&str] = &["name", "type", "info", "options", "idIndex"];
    let (mut name, mut typ) = (String::new(), String::new());
    for (k, v) in &d.0 {
        match field_of(k, FIELDS) {
            Some("name") => name = string_field(v, "name")?,
            Some("type") => typ = string_field(v, "type")?,
            Some("info") => collection_info(v)?,
            Some("idIndex") => id_index(v)?,
            // Options is a bson.Raw: any value.
            _ => {}
        }
    }
    let typ = if typ.is_empty() {
        "collection".to_string()
    } else {
        typ
    };
    Ok((name, typ))
}

/// `Info *struct{ReadOnly bool; UUID *primitive.Binary}`.
fn collection_info(v: &Bson) -> Result<()> {
    let d = match v {
        Bson::Null | Bson::Undefined => return Ok(()),
        Bson::Document(d) => d,
        other => {
            return Err(key_error(
                "info",
                &format!(
                    "cannot decode {} into a struct {{ ReadOnly bool \"bson:\\\"readOnly\\\"\"; UUID *primitive.Binary \"bson:\\\"uuid\\\"\" }}",
                    crate::bson::type_name(other)
                ),
            ));
        }
    };
    for (k, v) in &d.0 {
        match field_of(k, &["readOnly", "uuid"]) {
            Some("readOnly") => {
                crate::bson::godecode::boolean(v).map_err(|e| key_error("info.readOnly", &e))?;
            }
            Some("uuid") => match v {
                Bson::Binary(..) | Bson::Null | Bson::Undefined => {}
                other => {
                    return Err(key_error(
                        "info.uuid",
                        &format!("cannot decode {} into a Binary", crate::bson::type_name(other)),
                    ));
                }
            },
            _ => {}
        }
    }
    Ok(())
}

/// `IDIndex *IndexSpecification`: its `UnmarshalBSON` gets the value's bytes, which
/// `bson.Unmarshal` reads as a document (`EOF` below four bytes, `invalid document
/// length` when the first four do not give the size).
fn id_index(v: &Bson) -> Result<()> {
    let d = match v {
        Bson::Null | Bson::Undefined => return Ok(()),
        Bson::Document(d) | Bson::Array(d) => d.clone(),
        other => {
            let raw = crate::bson::encode_value(other)?;
            let Some(l) = raw.get(..4) else {
                return Err(key_error("idIndex", "EOF"));
            };
            if i32::from_le_bytes([l[0], l[1], l[2], l[3]]) as i64 != raw.len() as i64 {
                return Err(key_error("idIndex", "invalid document length"));
            }
            match crate::bson::decode_document(&raw) {
                Ok(d) => d,
                Err(_) => return Err(key_error("idIndex", "EOF")),
            }
        }
    };
    index_spec_at(&d, "idIndex.").map(|_| ())
}

struct IndexSpec {
    name: String,
    def: String,
    version: i32,
    unique: Option<bool>,
}

/// `IndexSpecification.UnmarshalBSON` (`unmarshalIndexSpecification`).
fn index_spec(d: &Document) -> Result<IndexSpec> {
    index_spec_at(d, "")
}

fn index_spec_at(d: &Document, prefix: &str) -> Result<IndexSpec> {
    const FIELDS: &[&str] = &[
        "name",
        "ns",
        "key",
        "v",
        "expireAfterSeconds",
        "sparse",
        "unique",
        "clustered",
    ];
    let mut spec = IndexSpec {
        name: String::new(),
        def: String::new(),
        version: 0,
        unique: None,
    };
    for (k, v) in &d.0 {
        let Some(f) = field_of(k, FIELDS) else {
            continue;
        };
        let path = format!("{prefix}{f}");
        let err = |e: String| key_error(&path, &e);
        match f {
            "name" => spec.name = string_field(v, &path)?,
            "ns" => {
                string_field(v, &path)?;
            }
            // KeysDocument bson.Raw: the value's bytes whatever its type; Raw.String()
            // reads them as a document.
            "key" => {
                spec.def = match v {
                    Bson::Document(k) => go_document_string(k)?,
                    other => crate::bson::raw_document_string(&crate::bson::encode_value(other)?)?,
                }
            }
            "v" => spec.version = crate::bson::godecode::int32(v).map_err(err)?,
            "expireAfterSeconds" => {
                if !matches!(v, Bson::Null | Bson::Undefined) {
                    crate::bson::godecode::int32(v).map_err(err)?;
                }
            }
            "unique" => spec.unique = crate::bson::godecode::opt_bool(v).map_err(err)?,
            _ => {
                crate::bson::godecode::opt_bool(v).map_err(err)?;
            }
        }
    }
    Ok(spec)
}

/// `buildCountResult`: every element in order; `n` through `AsInt64OK`, or the `cursor`
/// form (`$collStats`), whose lookups panic in Go when the shapes are wrong (D7).
fn count_result(reply: &Document) -> Result<i64> {
    let mut n = 0i64;
    let wrong = |t: &Bson| {
        Error::Go(format!(
            "response field 'n' is type int64, but received BSON type {}",
            crate::bson::type_name(t)
        ))
    };
    for (k, v) in &reply.0 {
        match k.as_slice() {
            b"n" => n = crate::bson::as_int64_ok(v).ok_or_else(|| wrong(v))?,
            b"cursor" => {
                let Bson::Document(c) = v else {
                    return Err(Error::Unsupported(godiag::crash::panic(format!(
                        "Call of bsoncore.Value.Document on {} type",
                        crate::bson::type_name(v)
                    ))));
                };
                let Some(fb) = c.get("firstBatch") else {
                    return Err(Error::Go("element not found".into()));
                };
                let Bson::Array(fb) = fb else {
                    return Err(Error::Unsupported(godiag::crash::panic(format!(
                        "Call of bsoncore.Value.Array on {} type",
                        crate::bson::type_name(fb)
                    ))));
                };
                let Some(first) = fb.values().next() else {
                    return Err(Error::Unsupported(godiag::crash::panic("out of bounds")));
                };
                let Bson::Document(first) = first else {
                    return Err(Error::Unsupported(godiag::crash::panic(format!(
                        "Call of bsoncore.Value.Document on {} type",
                        crate::bson::type_name(first)
                    ))));
                };
                let Some(c) = first.get("n") else {
                    return Err(Error::Go("element not found".into()));
                };
                n = crate::bson::as_int64_ok(c).ok_or_else(|| wrong(v))?;
            }
            _ => {}
        }
    }
    Ok(n)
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

    /// `tests/fixtures/specs/cases.tsv`: BSON documents (generated, with mutated raw bytes)
    /// and what Go's `bson.Unmarshal` into `mongo.CollectionSpecification` /
    /// `mongo.IndexSpecification` and `bson.Raw.String()` give for them (the probe is
    /// described in `tests/fixtures/specs/README.md`).
    #[test]
    fn specifications_match_go() {
        let q = |s: &str| crate::gostr::quote(s).unwrap();
        let mut n = 0;
        let corpus = include_bytes!("../tests/fixtures/specs/cases.tsv");
        for line in corpus.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let tab = line.iter().position(|&b| b == b'\t').unwrap();
            let input = std::str::from_utf8(&line[..tab]).unwrap();
            let want = &line[tab + 1..];
            let (kind, hex) = input.split_once(' ').unwrap();
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let got = match kind {
                "raw" => format!(
                    "OK {}",
                    crate::bson::raw_document_string(&bytes).unwrap()
                ),
                _ => {
                    let d = crate::bson::decode_document(&bytes).unwrap();
                    let r = if kind == "coll" {
                        collection_spec(&d).map(|(name, typ)| {
                            format!("OK name={} type={}", q(&name), q(&typ))
                        })
                    } else {
                        index_spec(&d).map(|s| {
                            let u = s.unique.map_or("nil".to_string(), |b| b.to_string());
                            format!(
                                "OK name={} v={} unique={u} def={}",
                                q(&s.name),
                                s.version,
                                s.def
                            )
                        })
                    };
                    match r {
                        Ok(t) => t,
                        Err(Error::Go(e)) => format!("ERR {e}"),
                        Err(e) => panic!("{input}: {e:?}"),
                    }
                }
            };
            assert_eq!(
                schema_rs::gostr::unescape(&got).as_ref(),
                want,
                "{input}: {got}"
            );
            n += 1;
        }
        assert!(n > 700);
    }

    #[test]
    fn count_result_follows_build_count_result() {
        let d = |pairs: &[(&str, Bson)]| doc(pairs);
        assert_eq!(count_result(&d(&[])).unwrap(), 0);
        assert_eq!(count_result(&d(&[("n", Bson::Double(3.9))])).unwrap(), 3);
        assert_eq!(
            count_result(&d(&[("n", Bson::Int32(1)), ("n", Bson::Int64(7))])).unwrap(),
            7
        );
        match count_result(&d(&[("n", Bson::String(b"1".to_vec()))])) {
            Err(Error::Go(m)) => assert_eq!(
                m,
                "response field 'n' is type int64, but received BSON type string"
            ),
            other => panic!("{other:?}"),
        }
        let cursor = |fb: Bson| d(&[("cursor", Bson::Document(doc(&[("firstBatch", fb)])))]);
        let batch = Bson::Array(doc(&[("0", Bson::Document(doc(&[("n", Bson::Int32(4))])))]));
        assert_eq!(count_result(&cursor(batch)).unwrap(), 4);
        let _ = godiag::crash::take();
        assert!(matches!(
            count_result(&cursor(Bson::Array(Document::new()))),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(
            godiag::crash::take().map(|c| c.first_line()).as_deref(),
            Some("panic: out of bounds")
        );
    }
}
