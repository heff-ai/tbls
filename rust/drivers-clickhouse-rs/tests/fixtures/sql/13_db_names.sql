-- Database names that need quoting in the bound query (', \) and percent-encoding in the URL.
-- dsn: clickhouse://default@localhost:9000/tblsch_q'uote
-- dsn: clickhouse://default@localhost:9000/tblsch_%E6%97%A5%E6%9C%AC
-- dsn: clickhouse://default@localhost:9000/tblsch_back%5Cslash
-- dsn: clickhouse://default@localhost:9000/tblsch_sp%20ace
CREATE DATABASE `tblsch_q'uote`;
CREATE TABLE `tblsch_q'uote`.t (x UInt8) ENGINE = Memory COMMENT 'quoted db';
CREATE DATABASE `tblsch_日本`;
CREATE TABLE `tblsch_日本`.`表` (`列` UInt8) ENGINE = Memory;
CREATE DATABASE `tblsch_back\\slash`;
CREATE TABLE `tblsch_back\\slash`.t (x UInt8) ENGINE = Memory;
CREATE DATABASE `tblsch_sp ace`;
CREATE TABLE `tblsch_sp ace`.t (x UInt8) ENGINE = Memory;
