-- MySQL 8: a FK column named "a, b" is split into two names by strings.Split(", ").
DROP DATABASE IF EXISTS tbls_rs_my8_err_fk_comma;
CREATE DATABASE tbls_rs_my8_err_fk_comma;
USE tbls_rs_my8_err_fk_comma;
CREATE TABLE p (id INT PRIMARY KEY);
CREATE TABLE child (id INT PRIMARY KEY, `a, b` INT, FOREIGN KEY (`a, b`) REFERENCES p (id));
