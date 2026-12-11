//! tbls `drivers/snowflake/snowflake.go`.

use schema_rs::{Column, Driver, Schema, Table};

use crate::Options;
use crate::conn::Arg;
use crate::db::{Db, Dest, scan};
use crate::errors::Result;

const TABLES_SQL: &str = "SELECT table_name, table_type, comment FROM information_schema.tables WHERE table_schema = ? order by table_name";
const COLUMNS_SQL: &str = "select column_name, column_default, is_nullable, data_type, comment\nfrom information_schema.columns\nwhere table_schema = ? and table_name = ? order by ordinal_position";

/// The tbls Snowflake driver (`snowflake.Snowflake`) over a `database/sql` pool.
pub struct Snowflake {
    db: Db,
}

/// `quoteIdentifier`.
pub fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn convert_column_nullable(s: &str) -> bool {
    s != "NO"
}

impl Snowflake {
    /// `snowflake.New(db)`.
    pub fn new(db: Db) -> Self {
        Snowflake { db }
    }

    /// What `datasource.Analyze` does for a Snowflake DSN: `dburl.Open` (`sql.Open` with
    /// the driver DSN), `db.Ping()`, `snowflake.New(db)`. On a ping error the pool is
    /// closed (`defer db.Close()`) and the error returned.
    pub fn open(driver_dsn: &str, opts: Options) -> Result<Snowflake> {
        let mut db = Db::open(driver_dsn, opts)?;
        if let Err(e) = db.ping() {
            db.close();
            return Err(e);
        }
        Ok(Snowflake { db })
    }

    /// [`Snowflake::open`] for a `datasource_rs::SqlTarget` of kind `Snowflake`, with the
    /// default transport.
    pub fn open_target(t: &datasource_rs::SqlTarget) -> Result<Snowflake> {
        Self::open(&t.driver_dsn, Options::default())
    }

    /// `db.Close()` without analyzing (a deferred close that runs while the caller fails).
    pub fn close(self) {
        self.db.close();
    }

    /// `(*Snowflake).Analyze`, then `db.Close()` (the deferred close of
    /// `datasource.Analyze`).
    pub fn analyze(mut self, s: &mut Schema) -> Result<()> {
        let r = self.analyze_inner(s);
        self.db.close();
        r
    }

    /// `(*Snowflake).Info`.
    pub fn info(&mut self) -> Result<Driver> {
        let rows = self.db.query("SELECT CURRENT_VERSION();", &[])?;
        // QueryRow(...).Scan: one Next, then Close.
        rows.finish_after_first();
        if rows.rows.is_empty() {
            // Row.Scan: the rows' error, else ErrNoRows.
            if let Some(e) = rows.err {
                return Err(e);
            }
            return Err(crate::errors::go("sql: no rows in result set"));
        }
        let v = scan(&rows, 0, &[Dest::Str])?;
        Ok(Driver {
            name: "snowflake".to_string(),
            database_version: v.into_iter().next().flatten().unwrap_or_default(),
            meta: None,
        })
    }

    fn analyze_inner(&mut self, s: &mut Schema) -> Result<()> {
        let d = self.info()?;
        s.driver = Some(d);
        let (table_rows, held) = self
            .db
            .query_held(TABLES_SQL, &[Arg::Text(s.name.clone())])?;
        let r = self.tables(s, &table_rows);
        // `defer tableRows.Close()`
        table_rows.close();
        self.db.release(held);
        let tables = r?;
        s.tables.clear();
        for t in tables {
            let (table, columns) = t;
            let id = s.push_table(table);
            for c in columns {
                s.push_column(id, c);
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn tables(
        &mut self,
        s: &Schema,
        table_rows: &crate::conn::Rows,
    ) -> Result<Vec<(Table, Vec<Column>)>> {
        let mut tables = Vec::new();

        for i in 0..table_rows.rows.len() {
            table_rows.next_row(i);
            let v = scan(table_rows, i, &[Dest::Str, Dest::Str, Dest::NullStr])?;
            let mut it = v.into_iter();
            let table_name = it.next().flatten().unwrap_or_default();
            let table_type = it.next().flatten().unwrap_or_default();
            let comment = it.next().flatten().unwrap_or_default();
            let mut table = Table {
                name: table_name.clone(),
                r#type: table_type.clone(),
                comment,
                ..Default::default()
            };
            let obj = match table_type.as_str() {
                "BASE TABLE" => "table",
                "VIEW" => "view",
                _ => "",
            };
            if !obj.is_empty() {
                let defs = self.db.query(
                    "SELECT GET_DDL(?, ?)",
                    &[
                        Arg::Text(obj.to_string()),
                        Arg::Text(quote_identifier(&table_name)),
                    ],
                )?;
                for j in 0..defs.rows.len() {
                    defs.next_row(j);
                    let v = scan(&defs, j, &[Dest::Str]);
                    let v = deferred_close(v, &[&defs])?;
                    table.def = v.into_iter().next().flatten().unwrap_or_default();
                }
                defs.finish();
            }
            let col_rows = deferred_close(
                self.db.query(
                    COLUMNS_SQL,
                    &[Arg::Text(s.name.clone()), Arg::Text(table_name.clone())],
                ),
                &[],
            )?;
            let mut columns = Vec::new();
            for j in 0..col_rows.rows.len() {
                col_rows.next_row(j);
                let v = scan(
                    &col_rows,
                    j,
                    &[
                        Dest::Str,
                        Dest::NullStr,
                        Dest::Str,
                        Dest::Str,
                        Dest::NullStr,
                    ],
                );
                let v = deferred_close(v, &[&col_rows])?;
                let mut it = v.into_iter();
                let name = it.next().flatten().unwrap_or_default();
                let default = it.next().flatten();
                let is_nullable = it.next().flatten().unwrap_or_default();
                let data_type = it.next().flatten().unwrap_or_default();
                let comment = it.next().flatten().unwrap_or_default();
                columns.push(Column {
                    name,
                    r#type: data_type,
                    nullable: convert_column_nullable(&is_nullable),
                    default,
                    comment,
                    ..Default::default()
                });
            }
            col_rows.finish();
            tables.push((table, columns));
        }
        table_rows.finish();
        Ok(tables)
    }
}

/// On an error return, the rows still open are closed (Go's deferred `Close` calls run
/// before the function returns; closing rows read to the end does nothing).
fn deferred_close<T>(r: Result<T>, open: &[&crate::conn::Rows]) -> Result<T> {
    if r.is_err() {
        for rows in open.iter().rev() {
            rows.close();
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::quote_identifier;

    #[test]
    fn quote() {
        // drivers/snowflake/snowflake_test.go
        for (i, w) in [
            ("USERS", "\"USERS\""),
            ("schema_migrations", "\"schema_migrations\""),
            ("MixedCase", "\"MixedCase\""),
            ("with\"quote", "\"with\"\"quote\""),
        ] {
            assert_eq!(quote_identifier(i), w);
        }
    }
}
