-- MySQL 8: parseFK trims '"' from the parent table name, so a table named "q" (with the
-- quotes) is not found and becomes an external table q.
DROP DATABASE IF EXISTS tbls_rs_my8_fk_dquote;
CREATE DATABASE tbls_rs_my8_fk_dquote;
USE tbls_rs_my8_fk_dquote;
CREATE TABLE `"q"` (id INT PRIMARY KEY);
CREATE TABLE child (id INT PRIMARY KEY, q_id INT, FOREIGN KEY (q_id) REFERENCES `"q"` (id));
