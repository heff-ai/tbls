-- Go-map-order cases (Unsupported in the port): one table receives references from two
-- different tables; two different dependencies are missing.
-- dsn: clickhouse://default@localhost:9000/tblsch_ra
-- dsn: clickhouse://default@localhost:9000/tblsch_rm
CREATE DATABASE tblsch_ra;
CREATE DATABASE tblsch_r1;
CREATE DATABASE tblsch_r2;
CREATE DATABASE tblsch_rm;
CREATE TABLE tblsch_ra.a (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE TABLE tblsch_ra.b (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE TABLE tblsch_ra.x (id UInt64) ENGINE = Memory;
CREATE MATERIALIZED VIEW tblsch_r1.x ENGINE = Memory AS SELECT id FROM tblsch_ra.a;
CREATE MATERIALIZED VIEW tblsch_r2.x ENGINE = Memory AS SELECT id FROM tblsch_ra.b;
CREATE TABLE tblsch_rm.a (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE TABLE tblsch_rm.b (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE MATERIALIZED VIEW tblsch_r1.mv_a ENGINE = Memory AS SELECT id FROM tblsch_rm.a;
CREATE MATERIALIZED VIEW tblsch_r1.mv_b ENGINE = Memory AS SELECT id FROM tblsch_rm.b;
