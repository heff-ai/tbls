-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE tags (
  "CHECK" REAL PRIMARY KEY NOT NULL, "key" varchar (255) UNIQUE Check (abs(updated) < 5), "Order" varchar (255) UNIQUE CHECK -- c
  (length("CHECK") > 2), data double precision, value NOT NULL DEFAULT -1, updated DEFAULT '<&>', body BOOLEAN
);
CREATE INDEX tags_idx0 ON `tags` ("CHECK");
CREATE INDEX "tags_idx1" ON "tags" (`body` COLLATE NOCASE, "Order");
CREATE TABLE t1 ("é" BOOLEAN PRIMARY KEY DESC, "名前" VARCHAR(10) DEFAULT 1
);
CREATE INDEX "t1_idx0" ON t1 ("é" DESC) WHERE "é" IS NOT NULL;
CREATE TABLE "テーブル" (
  amount CHARACTER(20) check -- c
  (amount > 0)
);
CREATE TABLE `b` ("z9" INTEGER PRIMARY KEY
);
CREATE INDEX "b_idx0" ON b (z9);
CREATE INDEX b_idx1 ON [b] (z9 COLLATE NOCASE) WHERE z9 IS NOT NULL;
CREATE TABLE CamelCase (check_col TEXT,
	value CHARACTER(20),
	`idx` BLOB,
	PRIMARY KEY ("idx", [value])
);
CREATE INDEX "CamelCase_idx0" ON `CamelCase` (lower([idx])) WHERE "idx" IS NOT NULL;
CREATE INDEX CamelCase_idx1 ON "CamelCase" ("idx");
CREATE INDEX CamelCase_idx2 ON CamelCase (check_col DESC);
CREATE VIEW v_b0 AS SELECT t.z9 AS c0, u.check_col AS c1 FROM b AS t LEFT JOIN "CamelCase" AS u ON 1 = 1;
CREATE VIRTUAL TABLE "fts_7" USING fts5(a, b);
