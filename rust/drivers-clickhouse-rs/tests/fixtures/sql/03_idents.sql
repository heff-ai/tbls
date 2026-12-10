-- Unicode and quoted identifiers, comments with newlines, quotes, backslashes and emoji.
-- dsn: clickhouse://default@localhost:9000/tblsch_ident
CREATE DATABASE tblsch_ident COMMENT 'db comment';
CREATE TABLE tblsch_ident.`テーブル` (`列1` UInt32 COMMENT 'コメント 🦀', `my col` String COMMENT 'line1
line2	tab', `a"b` String DEFAULT 'q\'s', `a'b` String, `a``b` Int8, `a.b` UInt8) ENGINE = MergeTree ORDER BY `列1` COMMENT 'テーブルの説明
二行目';
CREATE TABLE tblsch_ident.`my table` (`id` UInt64, `back\\slash` String COMMENT 'back\\slash \'q\' "dq"') ENGINE = Memory COMMENT 'emoji 🦀🎉 and "quotes"';
CREATE TABLE tblsch_ident.`🦀` (`x` Int32) ENGINE = Log;
CREATE TABLE tblsch_ident.`1starts_with_digit` (`1x` Int32) ENGINE = TinyLog;
CREATE TABLE tblsch_ident.`a.b` (`c.d` Int32) ENGINE = StripeLog;
CREATE TABLE tblsch_ident.`a"b` (`x` Int32) ENGINE = Null;
CREATE TABLE tblsch_ident.`a'b` (`x` Int32) ENGINE = Null;
CREATE TABLE tblsch_ident.`a``b` (`x` Int32) ENGINE = Null;
CREATE TABLE tblsch_ident.`UPPER` (`X` Int32, `x` Int32) ENGINE = Null;
CREATE TABLE tblsch_ident.`upper` (`X` Int32) ENGINE = Null;
CREATE VIEW tblsch_ident.`ビュー` AS SELECT `列1`, `my col` FROM tblsch_ident.`テーブル`;
