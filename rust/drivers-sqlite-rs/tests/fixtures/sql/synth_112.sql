-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE tags (`a b` DATETIME PRIMARY KEY,
  `body` varchar (255),
  `y` DATETIME DEFAULT 1 UNIQUE,
  "Title",
  "Order" INT DEFAULT -1,
  "CHECK" BOOLEAN GENERATED ALWAYS AS ("a b" || '') VIRTUAL) WITHOUT ROWID;
CREATE INDEX tags_idx0 ON tags ("CHECK");
CREATE INDEX tags_idx1 ON "tags" ("Order" ASC);
CREATE TABLE `t2` (
  [key] CHARACTER(20) PRIMARY KEY REFERENCES "tags" ("Order") ON DELETE NO ACTION, [e] double precision REFERENCES [tags] ("CHECK") ON DELETE SET DEFAULT, "a b" DECIMAL(10, 2) NOT NULL, "ü" REAL NOT NULL DEFAULT TRUE Check
  ("a b" IS NOT NULL), UNIQUE ("key", "a b")
);
CREATE TABLE t1 ([user_id] DECIMAL(10, 2) PRIMARY KEY REFERENCES "t2" ON DELETE RESTRICT, "é" BLOB DEFAULT 1 UNIQUE, "a b" REFERENCES "t2" ("e") ON DELETE SET NULL, check_col BLOB DEFAULT 0 REFERENCES t2 ("a b"), UNIQUE ("é", "check_col")
);
CREATE TABLE a (
  "from" REAL PRIMARY KEY CHECK
  (Title BETWEEN 0 AND 10),
  `Title` VARCHAR(10) NOT NULL UNIQUE,
  [código]);
CREATE INDEX a_idx0 ON a (`código` ASC, `from`);
CREATE UNIQUE INDEX `a_idx1` ON a (Title) WHERE Title IS NOT NULL;
CREATE UNIQUE INDEX [a_idx2] ON "a" (Title COLLATE NOCASE, "from");
CREATE VIEW v_a0 AS  SELECT "Title", "from", "código" FROM a;
CREATE VIEW v_t21 AS
  SELECT "key", "ü", "a b" FROM t2;
CREATE VIEW "v_tags2" AS SELECT t."a b" AS c0, u."key" AS c1 FROM "tags" AS t LEFT JOIN t2 AS u ON 1 = 1;
CREATE TRIGGER `trg_t1` AFTER INSERT ON "t1" BEGIN SELECT 1; END;
