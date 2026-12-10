CREATE TABLE "CamelCase" ("y" DECIMAL(10, 2) PRIMARY KEY DESC COLLATE NOCASE,
	"key" INT NOT NULL
) WITHOUT ROWID;
CREATE UNIQUE INDEX CamelCase_idx0 ON CamelCase (lower("y"), y) WHERE y IS NOT NULL;
CREATE INDEX CamelCase_idx1 ON CamelCase ("key" ASC);
CREATE INDEX CamelCase_idx2 ON CamelCase (y);
CREATE TABLE "テーブル" (
  x DATETIME DEFAULT (1 + 2) REFERENCES CamelCase ("key"), `body` BIGINT, PRIMARY KEY (body, "x")
);
CREATE UNIQUE INDEX "テーブル_idx0" ON "テーブル" (x COLLATE NOCASE, [body]) WHERE `x` IS NOT NULL;
CREATE INDEX "テーブル_idx1" ON `テーブル` (lower(x), "x");
CREATE VIEW v_CamelCase0 AS
  SELECT "key" FROM CamelCase;
CREATE VIEW `v_テーブル1` AS
  WITH w AS (SELECT x AS k FROM "テーブル") SELECT k FROM w;
CREATE VIEW "v_CamelCase2" AS	SELECT t."y" AS c0, u.x AS c1 FROM "CamelCase" AS t LEFT JOIN "テーブル" AS u ON 1 = 1;
CREATE VIRTUAL TABLE fts_6 USING FTS5(a, b);
