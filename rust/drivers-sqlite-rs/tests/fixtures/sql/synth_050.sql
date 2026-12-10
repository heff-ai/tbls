CREATE TABLE "hyphen-t" (
  name BIGINT DEFAULT '',
  "body");
CREATE INDEX hyphen_t_idx0 ON [hyphen-t] (lower(name));
CREATE TABLE "テーブル" ([a b] INT,
	"type" DATETIME,
	[id] TEXT Check  ("type" IN (1, 2, 3)),
	CONSTRAINT fk1 FOREIGN KEY ([a b], "type") REFERENCES "hyphen-t" (name, body) ON UPDATE RESTRICT
);
CREATE INDEX "テーブル_idx0" ON `テーブル` ("type");
CREATE INDEX "テーブル_idx1" ON [テーブル] ("a b" COLLATE NOCASE);
CREATE TABLE t1 (
  z9 REAL PRIMARY KEY NOT NULL,
	"amount" DATETIME DEFAULT (datetime('now'))
) WITHOUT ROWID;
CREATE INDEX t1_idx0 ON t1 (`z9` ASC);
CREATE INDEX [t1_idx1] ON "t1" (`amount`);
CREATE VIEW "v_テーブル0" AS -- c
  SELECT "id", "a b" FROM "テーブル";
CREATE VIEW `v_テーブル1` AS
  SELECT t.`a b` AS c0, u.[z9] AS c1 FROM "テーブル" AS t /* c */ LEFT JOIN "t1" AS u ON 1 = 1;
CREATE VIEW "v_t12" AS  WITH w AS (SELECT z9 AS k FROM "t1") SELECT k FROM w;
