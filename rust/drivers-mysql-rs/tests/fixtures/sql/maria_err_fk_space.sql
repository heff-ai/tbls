-- MariaDB 10.5: a parent table with a space cannot be parsed back by reFK.
DROP DATABASE IF EXISTS tbls_rs_maria_err_fk_space;
CREATE DATABASE tbls_rs_maria_err_fk_space;
USE tbls_rs_maria_err_fk_space;
CREATE TABLE `my parent` (id INT PRIMARY KEY);
CREATE TABLE child (id INT PRIMARY KEY, p_id INT, FOREIGN KEY (p_id) REFERENCES `my parent` (id));
