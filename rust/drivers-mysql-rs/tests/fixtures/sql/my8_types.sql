-- MySQL 8: every constraint / index / column kind the driver reads.
DROP DATABASE IF EXISTS tbls_rs_my8_types;
CREATE DATABASE tbls_rs_my8_types DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE tbls_rs_my8_types;
CREATE TABLE parents (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  code VARCHAR(10) NOT NULL,
  sub INT NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uq_code_sub (code, sub)
) AUTO_INCREMENT=1000 COMMENT='parent ''quoted'' "double" \\ backslash';
CREATE TABLE children (
  id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  parent_id BIGINT UNSIGNED NULL,
  parent_code VARCHAR(10),
  parent_sub INT,
  self_id INT NULL,
  amount DECIMAL(10,2) UNSIGNED ZEROFILL DEFAULT '1.50',
  status ENUM('a','b''c','d,e') NOT NULL DEFAULT 'a',
  flags SET('x','y','z') DEFAULT 'x,y',
  doc JSON,
  geo POINT NOT NULL SRID 4326,
  bits BIT(3) DEFAULT b'101',
  yr YEAR,
  bin VARBINARY(16) DEFAULT (UUID_TO_BIN(UUID())),
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  total DECIMAL(12,2) AS (amount * 2) STORED,
  label VARCHAR(40) AS (CONCAT(status, '-', IFNULL(parent_code, ''))) VIRTUAL COMMENT 'generated',
  note TEXT CHARACTER SET latin1 COLLATE latin1_bin COMMENT 'line1\nline2 "q" ''s''\ttab',
  dflt_null INT DEFAULT NULL,
  dflt_str VARCHAR(20) NOT NULL DEFAULT 'it''s "x"',
  dflt_empty VARCHAR(5) NOT NULL DEFAULT '',
  f FLOAT(7,3) DEFAULT 1.5,
  d DOUBLE DEFAULT 2e10,
  CONSTRAINT fk_parent FOREIGN KEY (parent_id) REFERENCES parents (id) ON DELETE CASCADE ON UPDATE SET NULL,
  CONSTRAINT fk_parent_code FOREIGN KEY (parent_code, parent_sub) REFERENCES parents (code, sub) ON DELETE SET NULL ON UPDATE RESTRICT,
  CONSTRAINT fk_self FOREIGN KEY (self_id) REFERENCES children (id) ON DELETE NO ACTION,
  CONSTRAINT chk_amount CHECK (amount >= 0),
  CHECK (yr > 1900),
  CONSTRAINT chk_not_enforced CHECK (f < 1000) NOT ENFORCED,
  KEY idx_expr ((LOWER(parent_code))),
  KEY idx_mixed (status, (yr + 1)),
  KEY idx_desc (created_at DESC, id),
  KEY idx_prefix (note(10)),
  FULLTEXT KEY ft_note (note),
  SPATIAL KEY sp_geo (geo),
  UNIQUE KEY uq_label (label),
  KEY idx_invisible (yr) INVISIBLE,
  KEY idx_mv ((CAST(doc->'$.tags' AS UNSIGNED ARRAY))),
  KEY idx_hash (dflt_str) USING HASH
) COMMENT='children table\nwith newline';
CREATE TABLE empty_one (x INT);
CREATE TABLE no_pk (a INT NULL, b INT NULL, UNIQUE KEY uq_ab (a, b), KEY idx_b (b));
CREATE TABLE implicit_pk (u INT NOT NULL, v INT, UNIQUE KEY uk (u), UNIQUE KEY uk2 (v, u));
CREATE TABLE memory_t (id INT PRIMARY KEY, k INT, KEY hk (k) USING HASH) ENGINE=MEMORY;
CREATE TABLE myisam_t (id INT PRIMARY KEY, body TEXT, FULLTEXT KEY ft (body)) ENGINE=MyISAM;
CREATE TABLE part_range (id INT NOT NULL, d DATE NOT NULL, PRIMARY KEY (id, d)) PARTITION BY RANGE (YEAR(d)) (PARTITION p0 VALUES LESS THAN (2000), PARTITION p1 VALUES LESS THAN MAXVALUE);
CREATE TABLE part_hash (id INT NOT NULL PRIMARY KEY, v INT) PARTITION BY HASH (id) PARTITIONS 4;
CREATE TABLE trig_log (id INT AUTO_INCREMENT PRIMARY KEY, msg VARCHAR(100));
CREATE VIEW v_children AS SELECT c.id, c.status, p.code FROM children c JOIN parents p ON p.id = c.parent_id;
CREATE VIEW v_of_v AS SELECT id, code FROM v_children WHERE status = 'a';
CREATE VIEW v_union AS SELECT id FROM parents UNION ALL SELECT id FROM children;
CREATE VIEW v_sub AS SELECT * FROM (SELECT id FROM parents) AS s WHERE id IN (SELECT parent_id FROM children);
CREATE ALGORITHM=MERGE SQL SECURITY INVOKER VIEW v_opts AS SELECT 1 AS one, 'x' AS `quoted "col"`;
DELIMITER //
CREATE TRIGGER trg_bi BEFORE INSERT ON children FOR EACH ROW
BEGIN
  SET NEW.dflt_str = CONCAT(NEW.dflt_str, '!');
  INSERT INTO trig_log (msg) VALUES ('before insert');
END//
CREATE TRIGGER trg_ai AFTER INSERT ON children FOR EACH ROW INSERT INTO trig_log (msg) VALUES ('after insert')//
CREATE TRIGGER trg_ai2 AFTER INSERT ON children FOR EACH ROW FOLLOWS trg_ai INSERT INTO trig_log (msg) VALUES ('after insert 2')//
CREATE TRIGGER trg_bu BEFORE UPDATE ON parents FOR EACH ROW SET NEW.sub = NEW.sub + 1//
CREATE TRIGGER trg_ad AFTER DELETE ON parents FOR EACH ROW INSERT INTO trig_log (msg) VALUES (CONCAT('deleted ', OLD.id))//
DELIMITER ;
