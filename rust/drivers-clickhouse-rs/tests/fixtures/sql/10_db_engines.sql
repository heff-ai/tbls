-- Database engines: Ordinary (old .inner. tables are not filtered), Memory, Lazy; a
-- user table named like an inner table (filtered with its columns and indices).
-- dsn: clickhouse://default@localhost:9000/tblsch_ordinary
-- dsn: clickhouse://default@localhost:9000/tblsch_memdb
-- dsn: clickhouse://default@localhost:9000/tblsch_lazy
-- dsn: clickhouse://default@localhost:9000/tblsch_inner
SET allow_deprecated_database_ordinary = 1;
CREATE DATABASE tblsch_ordinary ENGINE = Ordinary;
CREATE TABLE tblsch_ordinary.src (id UInt64) ENGINE = MergeTree ORDER BY id;
CREATE MATERIALIZED VIEW tblsch_ordinary.mv ENGINE = Memory AS SELECT id FROM tblsch_ordinary.src;
CREATE DATABASE tblsch_memdb ENGINE = Memory;
CREATE TABLE tblsch_memdb.t (x UInt8 COMMENT 'c') ENGINE = Memory COMMENT 'in a Memory database';
CREATE DATABASE tblsch_lazy ENGINE = Lazy(60);
CREATE TABLE tblsch_lazy.t (x UInt8) ENGINE = Log;
CREATE DATABASE tblsch_inner;
CREATE TABLE tblsch_inner.`.inner_id.custom` (x UInt8, INDEX ix x TYPE minmax GRANULARITY 1) ENGINE = MergeTree ORDER BY x;
CREATE TABLE tblsch_inner.`.inner.custom` (x UInt8) ENGINE = Memory;
CREATE TABLE tblsch_inner.`x.inner_id.y` (x UInt8) ENGINE = Memory;
CREATE TABLE tblsch_inner.visible (x UInt8, INDEX iv x TYPE minmax GRANULARITY 1) ENGINE = MergeTree ORDER BY x;
