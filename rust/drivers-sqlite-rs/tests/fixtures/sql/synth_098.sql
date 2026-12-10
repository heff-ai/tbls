-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "Comments" (`CHECK` INT PRIMARY KEY, [check_col] TEXT NOT NULL, "ü" REAL NOT NULL UNIQUE, "idx" UNIQUE, name double precision NOT NULL, "data" REAL CHECK (([name] >= 0 AND [name] < 100))) WITHOUT ROWID;
CREATE TABLE posts (
  "from" INTEGER PRIMARY KEY, amount CHARACTER(20) DEFAULT X'00'
) WITHOUT ROWID;
CREATE TABLE t2 ("ü" BLOB,
	created INTEGER,
	Title TEXT CONSTRAINT ck CHECK -- c
  (`名前` > 0),
	"name" BLOB,
	"名前" INTEGER NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX t2_idx0 ON t2 (lower("created")) WHERE `created` IS NOT NULL;
CREATE TABLE "docs" (y DATETIME PRIMARY KEY,
  z9 INT NOT NULL DEFAULT CURRENT_TIMESTAMP UNIQUE,
  "check_col" BIGINT CHECK /* c */ (("a b" >= 0 AND "a b" < 100)),
  "a b" TEXT REFERENCES "Comments" ON DELETE CASCADE);
CREATE UNIQUE INDEX docs_idx0 ON [docs] ("z9" COLLATE NOCASE);
CREATE TABLE users (
  x BIGINT PRIMARY KEY NOT NULL);
CREATE VIEW "v_Comments0" AS -- c
  SELECT t."CHECK" AS c0, u.`x` AS c1 FROM "Comments" AS t LEFT JOIN "users" AS u ON 1 = 1;
CREATE VIEW "v_Comments1" AS -- c
  SELECT t."CHECK" AS c0, u.x AS c1 FROM "Comments" AS t /* c */ LEFT JOIN "users" AS u ON 1 = 1;
CREATE VIEW v_Comments2 AS /* c */ SELECT "idx", "CHECK", "ü", data, check_col FROM [Comments];
