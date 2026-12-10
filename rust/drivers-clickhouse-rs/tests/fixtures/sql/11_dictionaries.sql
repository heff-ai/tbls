-- Dictionaries of several layouts and sources.
-- dsn: clickhouse://default@localhost:9000/tblsch_dict
CREATE DATABASE tblsch_dict;
CREATE TABLE tblsch_dict.src (id UInt64, k String, v String, start Date, end Date) ENGINE = MergeTree ORDER BY id;
CREATE DICTIONARY tblsch_dict.flat (id UInt64, v String DEFAULT 'none' EXPRESSION upper(v)) PRIMARY KEY id SOURCE(CLICKHOUSE(DB 'tblsch_dict' TABLE 'src')) LAYOUT(FLAT()) LIFETIME(0) COMMENT 'flat dictionary';
CREATE DICTIONARY tblsch_dict.hashed (k String, v String) PRIMARY KEY k SOURCE(CLICKHOUSE(QUERY 'SELECT k, v FROM tblsch_dict.src')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(MIN 0 MAX 10);
CREATE DICTIONARY tblsch_dict.ranged (id UInt64, start Date, end Date, v String) PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'src' DB 'tblsch_dict')) LAYOUT(RANGE_HASHED()) RANGE(MIN start MAX end) LIFETIME(300);
CREATE DICTIONARY tblsch_dict.hier (id UInt64, parent UInt64 HIERARCHICAL, v String INJECTIVE) PRIMARY KEY id SOURCE(NULL()) LAYOUT(HASHED()) LIFETIME(0);
CREATE TABLE tblsch_dict.dict_table (id UInt64, v String) ENGINE = Dictionary(tblsch_dict.flat);
