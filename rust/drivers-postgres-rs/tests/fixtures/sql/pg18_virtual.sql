-- PostgreSQL 18 virtual generated columns: Go fails with "unsupported pg_attribute.attrgenerated 'v'".
CREATE TABLE before_virtual (id integer PRIMARY KEY);
CREATE TABLE virtual_cols (a integer, b integer GENERATED ALWAYS AS (a + 1) VIRTUAL);
