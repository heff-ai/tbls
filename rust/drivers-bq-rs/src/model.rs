//! What `cloud.google.com/go/bigquery` makes of the decoded responses
//! (`bqToDatasetMetadata`, `TableIterator.fetch` / `bqToTable`, `bqToTableMetadata`), limited
//! to what tbls reads, plus every error and panic those conversions can produce: a panic
//! (nil pointer dereference: tbls crashes) is recorded as a Go crash and returned as
//! `Unsupported` (ADR-024: the front door prints Go's first line and exits 2), an error is
//! Go's text.

use schema_rs::{Error, Result};

use crate::gojson::{Kind, Val};
use crate::gotypes::{self, TYPES};

/// Go dereferences a nil pointer converting `what`: tbls crashes. Recorded through
/// `godiag::crash` (ADR-024, D7): the front door prints Go's `panic: runtime error: invalid
/// memory address or nil pointer dereference` line and exits 2; never a fallback to Go.
/// Checked against Go's panics in `tests/json_corpus.rs` (47 recorded panics).
fn nil_dereference_crash(what: &str) -> Error {
    let _ = what;
    Error::Unsupported(godiag::crash::nil_dereference())
}

/// A decoded value with its Go type.
#[derive(Clone, Copy)]
pub(crate) struct V<'a> {
    pub v: &'a Val,
    pub ty: usize,
}

impl<'a> V<'a> {
    pub fn new(v: &'a Val, ty: usize) -> Self {
        V { v, ty }
    }

    /// A struct field (through pointers); a nil pointer gives the zero value.
    pub fn f(&self, name: &str) -> V<'a> {
        V {
            v: self.v.field(self.ty, name),
            ty: Val::field_ty(self.ty, name),
        }
    }

    pub fn str(&self) -> &'a str {
        self.v.str()
    }

    pub fn is_nil(&self) -> bool {
        self.v.is_nil()
    }

    /// Slice elements with the element type.
    pub fn items(&self) -> Vec<V<'a>> {
        let ety = match TYPES.get(self.ty).map(|t| &t.kind) {
            Some(Kind::Slice(e)) => *e,
            _ => usize::MAX,
        };
        self.v.items().iter().map(|x| V { v: x, ty: ety }).collect()
    }

    pub fn entries(&self) -> Vec<(String, String)> {
        self.v.entries()
    }
}

/// The dataset metadata tbls reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetMetadata {
    pub description: String,
    /// `Labels` (unordered in Go).
    pub labels: Vec<(String, String)>,
}

/// `bqToDatasetMetadata`.
pub fn dataset_metadata(root: &Val) -> Result<DatasetMetadata> {
    let d = V::new(root, gotypes::ROOT_DATASET);
    if d.is_nil() {
        return Err(nil_dereference_crash("a null dataset"));
    }
    for a in d.f("access").items() {
        // bqToAccessEntry
        if a.is_nil() {
            return Err(nil_dereference_crash("a null access entry"));
        }
        let set = |n: &str| !a.f(n).str().is_empty();
        if set("domain") || set("groupByEmail") || set("userByEmail") || set("specialGroup") {
            continue;
        }
        if !a.f("view").is_nil() {
            continue;
        }
        if set("iamMember") || !a.f("routine").is_nil() {
            continue;
        }
        let ds = a.f("dataset");
        if !ds.is_nil() {
            if ds.f("dataset").is_nil() {
                return Err(nil_dereference_crash(
                    "an access entry's dataset without a dataset reference",
                ));
            }
            continue;
        }
        return Err(Error::Go("bigquery: invalid access value".into()));
    }
    Ok(DatasetMetadata {
        description: d.f("description").str().to_string(),
        labels: d.f("labels").entries(),
    })
}

/// A table reference from `tables.list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableRef {
    pub project_id: String,
    pub dataset_id: String,
    pub table_id: String,
}

/// One `tables.list` page: `(tables, nextPageToken)`. An element whose `tableReference` is
/// null is `None` (Go appends a nil `*Table`, and `Metadata` on it panics).
pub fn table_list(root: &Val) -> Result<(Vec<Option<TableRef>>, String)> {
    let l = V::new(root, gotypes::ROOT_TABLELIST);
    if l.is_nil() {
        return Err(nil_dereference_crash("a null table list"));
    }
    let mut out = Vec::new();
    for t in l.f("tables").items() {
        if t.is_nil() {
            return Err(nil_dereference_crash("a null element of tables"));
        }
        let r = t.f("tableReference");
        if r.is_nil() {
            out.push(None);
            continue;
        }
        out.push(Some(TableRef {
            project_id: r.f("projectId").str().to_string(),
            dataset_id: r.f("datasetId").str().to_string(),
            table_id: r.f("tableId").str().to_string(),
        }));
    }
    Ok((out, l.f("nextPageToken").str().to_string()))
}

/// `bigquery.FieldSchema` as tbls reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSchema {
    pub name: String,
    pub description: String,
    pub required: bool,
    pub r#type: String,
    pub schema: Vec<FieldSchema>,
}

/// The table metadata tbls reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableMetadata {
    pub full_id: String,
    pub description: String,
    pub r#type: String,
    pub view_query: String,
    pub labels: Vec<(String, String)>,
    pub schema: Vec<FieldSchema>,
}

/// `bqToFieldSchema` over `fields`.
fn fields(list: V<'_>) -> Result<Vec<FieldSchema>> {
    let mut out = Vec::new();
    for f in list.items() {
        if f.is_nil() {
            return Err(nil_dereference_crash("a null schema field"));
        }
        out.push(FieldSchema {
            name: f.f("name").str().to_string(),
            description: f.f("description").str().to_string(),
            required: f.f("mode").str() == "REQUIRED",
            r#type: f.f("type").str().to_string(),
            schema: fields(f.f("fields"))?,
        });
    }
    Ok(out)
}

/// `bqToSchema` (nil schema: no fields).
fn schema(s: V<'_>) -> Result<Vec<FieldSchema>> {
    if s.is_nil() {
        return Ok(Vec::new());
    }
    fields(s.f("fields"))
}

/// Go `base64.RawStdEncoding.DecodeString` errors (`illegal base64 data at input byte N`);
/// the decoded bytes are not needed.
fn raw_std_base64_check(s: &str) -> std::result::Result<(), String> {
    let b = s.as_bytes();
    let valid = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    let mut si = 0usize;
    loop {
        let mut j = 0usize;
        while j < 4 {
            if si == b.len() {
                if j == 1 {
                    return Err(format!("illegal base64 data at input byte {}", si - j));
                }
                return Ok(());
            }
            let c = b.get(si).copied().unwrap_or(0);
            si += 1;
            if valid(c) {
                j += 1;
                continue;
            }
            if c == b'\n' || c == b'\r' {
                continue;
            }
            return Err(format!("illegal base64 data at input byte {}", si - 1));
        }
    }
}

/// `bqToExternalDataConfig` (its errors and panics only).
fn external_data_config(q: V<'_>) -> Result<()> {
    schema(q.f("schema"))?;
    if !q.f("avroOptions").is_nil()
        || !q.f("csvOptions").is_nil()
        || !q.f("jsonOptions").is_nil()
        || !q.f("googleSheetsOptions").is_nil()
    {
        return Ok(());
    }
    let bt = q.f("bigtableOptions");
    if !bt.is_nil() {
        for fam in bt.f("columnFamilies").items() {
            if fam.is_nil() {
                return Err(nil_dereference_crash("a null Bigtable column family"));
            }
            for col in fam.f("columns").items() {
                if col.is_nil() {
                    return Err(nil_dereference_crash("a null Bigtable column"));
                }
                if col.f("qualifierString").str().is_empty() {
                    raw_std_base64_check(col.f("qualifierEncoded").str()).map_err(Error::Go)?;
                }
            }
        }
    }
    Ok(())
}

/// `bqToTableMetadata`.
pub fn table_metadata(root: &Val) -> Result<TableMetadata> {
    let t = V::new(root, gotypes::ROOT_TABLE);
    if t.is_nil() {
        return Err(nil_dereference_crash("a null table"));
    }
    let sch = schema(t.f("schema"))?;
    let edc = t.f("externalDataConfiguration");
    if !edc.is_nil() {
        external_data_config(edc)?;
    }
    let tc = t.f("tableConstraints");
    if !tc.is_nil() {
        for fk in tc.f("foreignKeys").items() {
            if fk.is_nil() {
                return Err(nil_dereference_crash("a null foreign key"));
            }
            for cr in fk.f("columnReferences").items() {
                if cr.is_nil() {
                    return Err(nil_dereference_crash("a null foreign key column reference"));
                }
            }
            if fk.f("referencedTable").is_nil() {
                return Err(nil_dereference_crash(
                    "a foreign key without referencedTable",
                ));
            }
        }
    }
    let view = t.f("view");
    Ok(TableMetadata {
        full_id: t.f("id").str().to_string(),
        description: t.f("description").str().to_string(),
        r#type: t.f("type").str().to_string(),
        view_query: if view.is_nil() {
            String::new()
        } else {
            view.f("query").str().to_string()
        },
        labels: t.f("labels").entries(),
        schema: sch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_errors() {
        assert_eq!(
            raw_std_base64_check("YQ="),
            Err("illegal base64 data at input byte 2".into())
        );
        assert_eq!(raw_std_base64_check("Y\nQ"), Ok(()));
        assert_eq!(
            raw_std_base64_check("Y"),
            Err("illegal base64 data at input byte 0".into())
        );
        assert_eq!(raw_std_base64_check(""), Ok(()));
    }
}
