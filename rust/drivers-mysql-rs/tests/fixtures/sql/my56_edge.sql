-- MySQL 5.6: constraints, indexes, types, unicode (3-byte: 5.6 stores comments as utf8),
-- triggers, views of views, partitions, empty table.
DROP DATABASE IF EXISTS tbls_rs_my56_edge;
CREATE DATABASE tbls_rs_my56_edge DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
USE tbls_rs_my56_edge;
CREATE TABLE parents (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  code VARCHAR(10) NOT NULL,
  sub INT NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uq_code_sub (code, sub)
) ENGINE=InnoDB AUTO_INCREMENT=77 COMMENT='parent ''quoted'' "double"';
CREATE TABLE children (
  id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  parent_id BIGINT UNSIGNED NULL,
  parent_code VARCHAR(10),
  parent_sub INT,
  self_id INT NULL,
  amount DECIMAL(10,2) UNSIGNED ZEROFILL DEFAULT '1.50',
  status ENUM('a','b''c','d,e') NOT NULL DEFAULT 'a',
  flags SET('x','y','z') DEFAULT 'x,y',
  bits BIT(3) DEFAULT b'101',
  yr YEAR,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  dt DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3),
  note TEXT CHARACTER SET latin1 COLLATE latin1_bin COMMENT 'line1\nline2 "q" ''s''\ttab',
  dflt_str VARCHAR(20) NOT NULL DEFAULT 'it''s "x"',
  f FLOAT(7,3) DEFAULT 1.5,
  CONSTRAINT fk_parent FOREIGN KEY (parent_id) REFERENCES parents (id) ON DELETE CASCADE ON UPDATE SET NULL,
  CONSTRAINT fk_parent_code FOREIGN KEY (parent_code, parent_sub) REFERENCES parents (code, sub) ON DELETE SET NULL,
  CONSTRAINT fk_self FOREIGN KEY (self_id) REFERENCES children (id) ON DELETE NO ACTION,
  CHECK (yr > 1900),
  KEY idx_prefix (note(10)),
  FULLTEXT KEY ft_note (note),
  KEY idx_multi (status, yr)
) COMMENT='children table\nwith newline';
CREATE TABLE `ユーザー` (`ID` INT PRIMARY KEY, `名前` VARCHAR(20) COMMENT '名前\n二行目') COMMENT='ユーザー表';
CREATE TABLE `my table` (`my col` INT PRIMARY KEY, `ユーザーID` INT, FOREIGN KEY (`ユーザーID`) REFERENCES `ユーザー` (`ID`));
CREATE TABLE empty_one (x INT);
CREATE TABLE no_pk (a INT NULL, b INT NULL, UNIQUE KEY uq_ab (a, b));
CREATE TABLE implicit_pk (u INT NOT NULL, UNIQUE KEY uk (u));
CREATE TABLE geo_t (id INT PRIMARY KEY, g GEOMETRY NOT NULL, SPATIAL KEY sp (g)) ENGINE=MyISAM;
CREATE TABLE part_range (id INT NOT NULL, d DATE NOT NULL, PRIMARY KEY (id, d)) PARTITION BY RANGE (YEAR(d)) (PARTITION p0 VALUES LESS THAN (2000), PARTITION p1 VALUES LESS THAN MAXVALUE);
CREATE TABLE trig_log (id INT AUTO_INCREMENT PRIMARY KEY, msg VARCHAR(100));
CREATE VIEW v_children AS SELECT c.id, c.status, p.code FROM children c JOIN parents p ON p.id = c.parent_id;
CREATE VIEW v_of_v AS SELECT id, code FROM v_children WHERE status = 'a';
CREATE VIEW `ビュー` AS SELECT `名前` FROM `ユーザー`;
DELIMITER //
CREATE TRIGGER trg_bi BEFORE INSERT ON children FOR EACH ROW
BEGIN
  SET NEW.dflt_str = CONCAT(NEW.dflt_str, '!');
  INSERT INTO trig_log (msg) VALUES ('before insert');
END//
CREATE TRIGGER trg_ad AFTER DELETE ON parents FOR EACH ROW INSERT INTO trig_log (msg) VALUES (CONCAT('deleted ', OLD.id))//
CREATE PROCEDURE p_args(IN a INT, OUT b VARCHAR(20))
BEGIN
  SET b = CONCAT(a, '');
END//
CREATE FUNCTION f_add(x INT, y BIGINT UNSIGNED) RETURNS BIGINT DETERMINISTIC
RETURN x + y//
CREATE FUNCTION f_none() RETURNS VARCHAR(10) DETERMINISTIC
RETURN 'x'//
DELIMITER ;
