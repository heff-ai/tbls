-- User-defined SQL functions (global: they also show up in every other database's
-- analysis while they exist).
-- dsn: clickhouse://default@localhost:9000/tblsch_func
CREATE DATABASE tblsch_func;
CREATE FUNCTION tblsch_f_plus AS (a, b) -> a + b;
CREATE FUNCTION tblsch_f_const AS () -> 'const;';
CREATE FUNCTION `tblsch_f_ユニコード` AS (x) -> concat(x, '🦀');
CREATE FUNCTION tblsch_f_nested AS (x) -> tblsch_f_plus(x, 1);
