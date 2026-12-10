-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE CamelCase (
  id BIGINT PRIMARY KEY NOT NULL UNIQUE,
  check_col REAL UNIQUE,
  "Title" CHARACTER(20) NOT NULL,
  "名前" INTEGER,
  e DEFAULT TRUE UNIQUE,
  "col-1" NUMERIC NOT NULL check ("col-1" IS NOT NULL),
  CONSTRAINT tck CHECK ((("col-1" + 1) * 2) > 0)
);
CREATE TABLE "テーブル" ("ü" NUMERIC COLLATE NOCASE,
	`post_id` BOOLEAN NOT NULL DEFAULT 'it''s',
	"Order" DATETIME REFERENCES CamelCase ("col-1") ON DELETE CASCADE,
	"amount" DATETIME,
	data UNIQUE CONSTRAINT ck CHECK /* c */ ("amount" BETWEEN 0 AND 10),
	`名前` double precision DEFAULT (datetime('now')),
	[from] varchar (255) GENERATED ALWAYS AS ("ü" || '') VIRTUAL,
	CONSTRAINT fk1 FOREIGN KEY (`Order`, amount) REFERENCES CamelCase ("check_col", "Title") ON UPDATE RESTRICT
);
CREATE INDEX "テーブル_idx0" ON "テーブル" (data DESC);
CREATE INDEX "テーブル_idx1" ON "テーブル" (lower("data"));
CREATE INDEX "テーブル_idx2" ON "テーブル" ("amount" DESC);
CREATE VIEW v_CamelCase0 AS
  SELECT t.id AS c0, u.`ü` AS c1 FROM "CamelCase" AS t -- c
  LEFT JOIN "テーブル" AS u ON 1 = 1;
CREATE VIEW v_CamelCase1 AS	SELECT t.`id` AS c0, u."ü" AS c1 FROM CamelCase AS t	LEFT JOIN "テーブル" AS u ON 1 = 1;
CREATE VIRTUAL TABLE "fts_4" USING fts4(a, b);
