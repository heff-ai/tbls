-- MariaDB 10.5: constraints, indexes, types, sequences, system-versioned tables, invisible
-- columns, CHECK constraints with the same name in two tables, JSON, INET6, routines.
DROP DATABASE IF EXISTS tbls_rs_maria_edge;
CREATE DATABASE tbls_rs_maria_edge DEFAULT CHARACTER SET utf8mb4;
USE tbls_rs_maria_edge;
CREATE TABLE parents (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  code VARCHAR(10) NOT NULL,
  sub INT NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uq_code_sub (code, sub)
) AUTO_INCREMENT=500 COMMENT='parent ''quoted'' "double" 😀';
CREATE TABLE children (
  id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  parent_id BIGINT UNSIGNED NULL,
  parent_code VARCHAR(10),
  parent_sub INT,
  self_id INT NULL,
  amount DECIMAL(10,2) UNSIGNED ZEROFILL DEFAULT 1.50,
  price INT CHECK (price > 0),
  status ENUM('a','b''c','d,e') NOT NULL DEFAULT 'a',
  flags SET('x','y','z') DEFAULT 'x,y',
  doc JSON,
  ip INET6,
  hidden_col INT INVISIBLE DEFAULT 7,
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  dflt_expr VARCHAR(40) DEFAULT (CONCAT('a', 'b')),
  total DECIMAL(12,2) AS (amount * 2) PERSISTENT,
  label VARCHAR(40) AS (CONCAT(status, '-', IFNULL(parent_code, ''))) VIRTUAL COMMENT 'generated',
  note TEXT COMMENT 'line1\nline2 "q" ''s'' 😀',
  CONSTRAINT fk_parent FOREIGN KEY (parent_id) REFERENCES parents (id) ON DELETE CASCADE ON UPDATE SET NULL,
  CONSTRAINT fk_parent_code FOREIGN KEY (parent_code, parent_sub) REFERENCES parents (code, sub) ON DELETE SET NULL,
  CONSTRAINT fk_self FOREIGN KEY (self_id) REFERENCES children (id),
  CONSTRAINT chk_amount CHECK (amount >= 0),
  CONSTRAINT same_name CHECK (price IS NULL OR price < 1000),
  KEY idx_prefix (note(10)),
  FULLTEXT KEY ft_note (note),
  UNIQUE KEY uq_label (label),
  KEY idx_desc (created_at, id)
) COMMENT='children table\nwith newline';
CREATE TABLE others (
  id INT PRIMARY KEY,
  price INT CHECK (price < 100),
  CONSTRAINT same_name CHECK (id > 0)
);
CREATE TABLE versioned (id INT PRIMARY KEY, v INT) WITH SYSTEM VERSIONING;
CREATE TABLE app_period (id INT, s DATE, e DATE, PERIOD FOR p(s, e), PRIMARY KEY (id, p WITHOUT OVERLAPS));
CREATE SEQUENCE seq_one START WITH 10 INCREMENT BY 5;
CREATE TABLE aria_t (id INT PRIMARY KEY, k INT, KEY (k)) ENGINE=Aria;
CREATE TABLE memory_t (id INT PRIMARY KEY, k INT, KEY hk (k) USING HASH) ENGINE=MEMORY;
CREATE TABLE `ユーザー` (`ID` INT PRIMARY KEY, `名前` VARCHAR(20) COMMENT '名前 😀\n2行目') COMMENT='ユーザー 🎉';
CREATE TABLE `my table` (`my col` INT PRIMARY KEY, `ユーザーID` INT, FOREIGN KEY (`ユーザーID`) REFERENCES `ユーザー` (`ID`));
CREATE TABLE empty_one (x INT);
CREATE TABLE no_pk (a INT NULL, b INT NULL, UNIQUE KEY uq_ab (a, b));
CREATE TABLE part_range (id INT NOT NULL, d DATE NOT NULL, PRIMARY KEY (id, d)) PARTITION BY RANGE (YEAR(d)) (PARTITION p0 VALUES LESS THAN (2000), PARTITION p1 VALUES LESS THAN MAXVALUE);
CREATE TABLE trig_log (id INT AUTO_INCREMENT PRIMARY KEY, msg VARCHAR(100));
CREATE VIEW v_children AS SELECT c.id, c.status, p.code FROM children c JOIN parents p ON p.id = c.parent_id;
CREATE VIEW v_of_v AS SELECT id, code FROM v_children WHERE status = 'a';
CREATE VIEW `ビュー` AS SELECT `名前` FROM `ユーザー`;
DELIMITER //
CREATE TRIGGER trg_bi BEFORE INSERT ON children FOR EACH ROW
BEGIN
  SET NEW.note = CONCAT(NEW.note, '!');
  INSERT INTO trig_log (msg) VALUES ('before insert');
END//
CREATE TRIGGER trg_ai AFTER INSERT ON children FOR EACH ROW INSERT INTO trig_log (msg) VALUES ('after insert')//
CREATE TRIGGER trg_ai2 AFTER INSERT ON children FOR EACH ROW FOLLOWS trg_ai INSERT INTO trig_log (msg) VALUES ('after insert 2')//
CREATE PROCEDURE p_args(IN a INT, OUT b VARCHAR(20), INOUT c DECIMAL(5,2))
BEGIN
  SET b = CONCAT(a, '');
END//
CREATE FUNCTION f_add(x INT, y BIGINT UNSIGNED) RETURNS BIGINT DETERMINISTIC
RETURN x + y//
CREATE FUNCTION f_none() RETURNS VARCHAR(10) DETERMINISTIC
RETURN 'x'//
DELIMITER ;
