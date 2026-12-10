CREATE TABLE "CamelCase" (`z9` TEXT PRIMARY KEY check
  (`名前` IN (1, 2, 3)),
	"名前" BLOB,
	status ANY UNIQUE,
	created INTEGER UNIQUE,
	"a b" TEXT DEFAULT 0 check (abs("a b") < 5)
) STRICT;
CREATE INDEX `CamelCase_idx0` ON "CamelCase" ("名前" ASC, created);
CREATE TABLE a (
  "updated" DATETIME DEFAULT '', "é" DATETIME DEFAULT 0 UNIQUE REFERENCES CamelCase ON DELETE SET DEFAULT, "name" varchar (255) REFERENCES "CamelCase" (z9) ON DELETE RESTRICT, UNIQUE ("updated", "é"), check ("é" LIKE '%(%'));
CREATE TABLE t1 (
  "y" VARCHAR(10) CHECK
  ("e" IS NOT NULL), `e` varchar (255) DEFAULT (datetime('now')) UNIQUE, "key" BLOB, Title NOT NULL Check  (length("名前") > 9), "名前" DEFAULT TRUE, PRIMARY KEY (`e`, "key"), UNIQUE ([e], Title)
);
CREATE INDEX "t1_idx0" ON t1 ("名前" DESC);
CREATE INDEX t1_idx1 ON t1 (e COLLATE NOCASE);
CREATE INDEX t1_idx2 ON t1 ("名前");
CREATE VIEW v_CamelCase0 AS -- c
  WITH w AS (SELECT z9 AS k FROM [CamelCase]) SELECT k FROM w;
CREATE VIEW "v_CamelCase1" AS  SELECT t."z9" AS c0, u."updated" AS c1 FROM "CamelCase" AS t  LEFT JOIN a AS u ON 1 = 1;
CREATE VIEW "v_a2" AS WITH w AS (SELECT updated AS k FROM a) SELECT k FROM w;
