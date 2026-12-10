-- Binary and latin1 defaults: MySQL prints binary defaults as hex, MariaDB returns the raw
-- bytes (0xFF is not UTF-8: Go keeps the bytes in its strings; the port declines).
DROP DATABASE IF EXISTS tbls_rs_maria_binary;
CREATE DATABASE tbls_rs_maria_binary;
USE tbls_rs_maria_binary;
CREATE TABLE b (id INT PRIMARY KEY, vb VARBINARY(4) DEFAULT 0xFF, bn BINARY(2) DEFAULT 'ab', bl VARBINARY(4) DEFAULT 0xC3A9, lat VARCHAR(4) CHARACTER SET latin1 DEFAULT 'é') COMMENT 'é';
CREATE TABLE utf_only (id INT PRIMARY KEY, bl VARBINARY(4) DEFAULT 0xC3A9, bits BIT(8) DEFAULT b'11111111');
