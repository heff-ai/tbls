-- MySQL 8: users with sha256_password, caching_sha2_password (non-ASCII password, empty
-- password); FLUSH PRIVILEGES empties the caching_sha2 cache, so the first connection of
-- each user takes the full authentication path (RSA public-key request over plain TCP).
DROP USER IF EXISTS 'tbls_rs_sha256'@'%', 'tbls_rs_csha2'@'%', 'tbls_rs_nopw'@'%';
DROP DATABASE IF EXISTS tbls_rs_my8_auth;
CREATE DATABASE tbls_rs_my8_auth;
CREATE TABLE tbls_rs_my8_auth.t (id INT PRIMARY KEY, v INT CHECK (v > 0));
CREATE USER 'tbls_rs_sha256'@'%' IDENTIFIED WITH sha256_password BY 'p@ss:w/rd';
CREATE USER 'tbls_rs_csha2'@'%' IDENTIFIED WITH caching_sha2_password BY 'pässwörd';
CREATE USER 'tbls_rs_nopw'@'%' IDENTIFIED WITH caching_sha2_password BY '';
GRANT SELECT, SHOW VIEW ON tbls_rs_my8_auth.* TO 'tbls_rs_sha256'@'%', 'tbls_rs_csha2'@'%', 'tbls_rs_nopw'@'%';
FLUSH PRIVILEGES;
