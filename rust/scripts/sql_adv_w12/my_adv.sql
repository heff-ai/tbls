DROP DATABASE IF EXISTS w12adv; CREATE DATABASE w12adv CHARACTER SET utf8mb4; USE w12adv;
DROP DATABASE IF EXISTS w12other; CREATE DATABASE w12other; 
CREATE TABLE w12other.ext (id int PRIMARY KEY);
CREATE TABLE parent (
  id bigint unsigned NOT NULL AUTO_INCREMENT,
  code varchar(32) CHARACTER SET latin1 COLLATE latin1_bin NOT NULL,
  e enum('a','b''c','d|e','ü') DEFAULT 'a' COMMENT 'enum | col',
  s set('x','y','z') DEFAULT 'x,y',
  j json,
  g int GENERATED ALWAYS AS (d * 2) VIRTUAL,
  gs varchar(40) AS (concat(code,'-')) STORED COMMENT 'stored gen',
  ts timestamp(3) NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  d decimal(30,10) DEFAULT '1.5',
  bits bit(5) DEFAULT b'101',
  blb blob,
  `weird ``col`` 🎉` int,
  pt point NOT NULL SRID 0,
  PRIMARY KEY (id),
  UNIQUE KEY uq_code (code),
  KEY idx_desc (d DESC, id),
  FULLTEXT KEY ft (gs),
  SPATIAL KEY sp (pt),
  KEY idx_func ((lower(code))),
  CONSTRAINT chk_d CHECK (d > 0)
) ENGINE=InnoDB COMMENT='parent\nwith | pipe 😀';
CREATE TABLE child (
  id int NOT NULL,
  pid bigint unsigned,
  a int, b int,
  PRIMARY KEY (id, a),
  CONSTRAINT fk_p FOREIGN KEY (pid) REFERENCES parent (id) ON DELETE SET NULL ON UPDATE CASCADE,
  CONSTRAINT fk_ext FOREIGN KEY (b) REFERENCES w12other.ext (id),
  KEY idx_inv (b) INVISIBLE
) ENGINE=InnoDB;
CREATE TABLE grandchild (x int, y int, CONSTRAINT fk_comp FOREIGN KEY (x, y) REFERENCES child (id, a));
CREATE TABLE part (id int, dt date) PARTITION BY RANGE (YEAR(dt)) (PARTITION p0 VALUES LESS THAN (2000), PARTITION p1 VALUES LESS THAN MAXVALUE);
CREATE TABLE `table with space` (`col-1` int COMMENT 'dash');
CREATE TABLE inv (a int, b int INVISIBLE);
CREATE TABLE myisam_t (a int) ENGINE=MyISAM;
CREATE ALGORITHM=MERGE SQL SECURITY INVOKER VIEW v1 AS SELECT p.id, c.a FROM parent p JOIN child c ON c.pid = p.id WITH CHECK OPTION;
CREATE VIEW v2 AS SELECT * FROM v1;
DELIMITER //
CREATE TRIGGER trg1 BEFORE INSERT ON parent FOR EACH ROW BEGIN SET NEW.code = upper(NEW.code); END//
CREATE PROCEDURE proc1(IN a int, OUT b varchar(10)) COMMENT 'proc c' BEGIN SET b = 'x'; END//
CREATE FUNCTION fn1(a int) RETURNS int DETERMINISTIC RETURN a + 1//
DELIMITER ;
