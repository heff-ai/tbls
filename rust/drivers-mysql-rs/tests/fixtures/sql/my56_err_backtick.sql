-- MySQL 5.6: SHOW CREATE TABLE `a`b` is a syntax error (Go splices the name unescaped).
DROP DATABASE IF EXISTS tbls_rs_my56_err_backtick;
CREATE DATABASE tbls_rs_my56_err_backtick;
USE tbls_rs_my56_err_backtick;
CREATE TABLE `a``b` (id INT PRIMARY KEY);
