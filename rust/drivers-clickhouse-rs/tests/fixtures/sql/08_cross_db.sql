-- A materialized view in another database fed by this one: the dependency is looked up by
-- name in this database (Go: "not found table"), or finds a same-named table (Go bug, kept).
-- dsn: clickhouse://default@localhost:9000/tblsch_xa
-- dsn: clickhouse://default@localhost:9000/tblsch_xb
-- dsn: clickhouse://default@localhost:9000/tblsch_xc
CREATE DATABASE tblsch_xa;
CREATE DATABASE tblsch_xb;
CREATE DATABASE tblsch_xc;
CREATE TABLE tblsch_xa.src (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE MATERIALIZED VIEW tblsch_xb.mv_elsewhere ENGINE = Memory AS SELECT id FROM tblsch_xa.src;
CREATE TABLE tblsch_xc.src (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE TABLE tblsch_xc.mv_same_name (id UInt64) ENGINE = Memory;
CREATE MATERIALIZED VIEW tblsch_xb.mv_same_name ENGINE = Memory AS SELECT id FROM tblsch_xc.src;
