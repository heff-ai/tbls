-- MySQL 8: a UNIQUE index made only of a functional key part.
DROP DATABASE IF EXISTS tbls_rs_my8_fn_unique;
CREATE DATABASE tbls_rs_my8_fn_unique;
USE tbls_rs_my8_fn_unique;
CREATE TABLE t (id INT PRIMARY KEY, code VARCHAR(10), UNIQUE KEY uq_fn ((LOWER(code))), UNIQUE KEY uq_mixed (id, (UPPER(code))));
