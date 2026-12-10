-- MySQL 8: foreign keys and views across databases.
DROP DATABASE IF EXISTS tbls_rs_my8_cross;
DROP DATABASE IF EXISTS tbls_rs_my8_other;
CREATE DATABASE tbls_rs_my8_other DEFAULT CHARACTER SET utf8mb4;
CREATE TABLE tbls_rs_my8_other.t (id INT PRIMARY KEY, code INT, UNIQUE KEY (code));
CREATE TABLE tbls_rs_my8_other.u (id INT PRIMARY KEY);
CREATE DATABASE tbls_rs_my8_cross DEFAULT CHARACTER SET utf8mb4;
USE tbls_rs_my8_cross;
CREATE TABLE t (id INT PRIMARY KEY);
CREATE TABLE `tbls_rs_my8_other.u` (id INT PRIMARY KEY, x INT);
CREATE TABLE c (
  id INT PRIMARY KEY,
  t_id INT,
  t_code INT,
  local_t INT,
  u_id INT,
  FOREIGN KEY (t_id) REFERENCES tbls_rs_my8_other.t (id) ON DELETE CASCADE,
  FOREIGN KEY (t_code) REFERENCES tbls_rs_my8_other.t (code),
  FOREIGN KEY (local_t) REFERENCES t (id),
  FOREIGN KEY (u_id) REFERENCES tbls_rs_my8_other.u (id)
);
CREATE VIEW v_cross AS SELECT c.id, o.code FROM c JOIN tbls_rs_my8_other.t o ON o.id = c.t_id;
CREATE VIEW v_local_qualified AS SELECT id FROM tbls_rs_my8_cross.t;
