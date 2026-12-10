CREATE TABLE "a" (
  "body" CHARACTER(20) DEFAULT NULL,
  check (typeof("body") = 'text'));
CREATE TABLE posts ("código" TEXT, `col-1` BLOB CHECK
  ("código" != '') REFERENCES "a" (`body`), "key" CHARACTER(20) NOT NULL UNIQUE COLLATE NOCASE, "Order" VARCHAR(10) REFERENCES "a" (body) ON DELETE RESTRICT, `created` NUMERIC, x DEFAULT '<&>', check (x != ''), CONSTRAINT fk1 FOREIGN KEY (`código`) REFERENCES a (body));
CREATE TRIGGER `trg_a` AFTER INSERT ON a BEGIN SELECT 1; END;
