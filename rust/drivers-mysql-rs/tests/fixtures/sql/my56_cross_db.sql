-- MySQL 5.6: foreign keys and views across databases.
DROP DATABASE IF EXISTS tbls_rs_my56_cross;
DROP DATABASE IF EXISTS tbls_rs_my56_other;
CREATE DATABASE tbls_rs_my56_other;
CREATE TABLE tbls_rs_my56_other.t (id INT PRIMARY KEY);
CREATE DATABASE tbls_rs_my56_cross;
USE tbls_rs_my56_cross;
CREATE TABLE t (id INT PRIMARY KEY);
CREATE TABLE c (id INT PRIMARY KEY, t_id INT, local_t INT, FOREIGN KEY (t_id) REFERENCES tbls_rs_my56_other.t (id), FOREIGN KEY (local_t) REFERENCES t (id));
CREATE VIEW v_cross AS SELECT c.id FROM c JOIN tbls_rs_my56_other.t o ON o.id = c.t_id;
