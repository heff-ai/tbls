-- Data skipping indices of every non-experimental type, on several tables.
-- dsn: clickhouse://default@localhost:9000/tblsch_indexes
CREATE DATABASE tblsch_indexes;
CREATE TABLE tblsch_indexes.b (id UInt64, s String, n Array(String), INDEX i_minmax id TYPE minmax GRANULARITY 1, INDEX i_set (id, s) TYPE set(0) GRANULARITY 2, INDEX i_bloom s TYPE bloom_filter GRANULARITY 1, INDEX i_bloom2 lower(s) TYPE bloom_filter(0.025) GRANULARITY 4, INDEX i_ngram s TYPE ngrambf_v1(3, 256, 2, 0) GRANULARITY 1, INDEX i_token s TYPE tokenbf_v1(256, 2, 0) GRANULARITY 1, INDEX i_arr n TYPE bloom_filter GRANULARITY 1) ENGINE = MergeTree ORDER BY id;
CREATE TABLE tblsch_indexes.a (x UInt8, y String, INDEX z_last x TYPE minmax GRANULARITY 1, INDEX a_first y TYPE set(100) GRANULARITY 1, INDEX `index with space` x * 2 TYPE minmax GRANULARITY 1) ENGINE = MergeTree ORDER BY x;
CREATE TABLE tblsch_indexes.c (x UInt8) ENGINE = MergeTree ORDER BY x;
ALTER TABLE tblsch_indexes.c ADD INDEX added x TYPE minmax GRANULARITY 1;
ALTER TABLE tblsch_indexes.c ADD INDEX added_first x TYPE set(1) GRANULARITY 1 FIRST;
