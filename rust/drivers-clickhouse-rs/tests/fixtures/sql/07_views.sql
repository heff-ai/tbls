-- Views, views of views, parameterized views, materialized views (inner table, TO table,
-- chains, several on one source), and a materialized view fed from another database.
-- dsn: clickhouse://default@localhost:9000/tblsch_views
-- dsn: clickhouse://default@localhost:9000/tblsch_views_src
CREATE DATABASE tblsch_views;
CREATE DATABASE tblsch_views_src;
CREATE TABLE tblsch_views_src.events (id UInt64, s String) ENGINE = MergeTree ORDER BY id;
CREATE TABLE tblsch_views.src (id UInt64, s String, ts DateTime) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY id;
CREATE TABLE tblsch_views.target (id UInt64, s String) ENGINE = MergeTree ORDER BY id;
CREATE VIEW tblsch_views.v1 AS SELECT id, s FROM tblsch_views.src;
CREATE VIEW tblsch_views.v2 AS SELECT id FROM tblsch_views.v1 WHERE id > 1;
CREATE VIEW tblsch_views.v_param AS SELECT * FROM tblsch_views.src WHERE id = {id:UInt64};
CREATE MATERIALIZED VIEW tblsch_views.mv_inner ENGINE = Memory AS SELECT id, s FROM tblsch_views.src;
CREATE MATERIALIZED VIEW tblsch_views.mv_to TO tblsch_views.target AS SELECT id, s FROM tblsch_views.src;
CREATE TABLE tblsch_views.target2 (id UInt64) ENGINE = Memory;
CREATE MATERIALIZED VIEW tblsch_views.mv_chain TO tblsch_views.target2 AS SELECT id FROM tblsch_views.target;
CREATE MATERIALIZED VIEW tblsch_views.mv_inner_merge ENGINE = MergeTree ORDER BY id POPULATE AS SELECT id, count() AS c FROM tblsch_views.src GROUP BY id;
CREATE MATERIALIZED VIEW tblsch_views.mv_from_other ENGINE = Memory AS SELECT id FROM tblsch_views_src.events;
CREATE MATERIALIZED VIEW tblsch_views.mv_join ENGINE = Memory AS SELECT a.id AS id, b.s AS s FROM tblsch_views.src AS a INNER JOIN tblsch_views.target AS b ON a.id = b.id;
CREATE VIEW tblsch_views.v_of_mv AS SELECT * FROM tblsch_views.mv_inner;
