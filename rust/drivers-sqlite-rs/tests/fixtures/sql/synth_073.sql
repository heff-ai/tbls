-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE a (e BIGINT,
  body DATETIME,
  [x] NUMERIC GENERATED ALWAYS AS (e || '') VIRTUAL,
  "名前" BLOB DEFAULT TRUE,
  "idx" VARCHAR(10) NOT NULL DEFAULT -1 COLLATE NOCASE,
  data VARCHAR(10));
CREATE TABLE "Comments" (
  "CHECK" BLOB DEFAULT 1,
	updated DATETIME DEFAULT (1 + 2),
	"from" INT CHECK -- c
  ("CHECK"
    > 0),
	PRIMARY KEY ("from", "CHECK"),
	CONSTRAINT tck CHECK (abs("CHECK") < 5));
CREATE UNIQUE INDEX [Comments_idx0] ON `Comments` ("from") WHERE "from" IS NOT NULL;
CREATE INDEX Comments_idx1 ON Comments ("from" DESC);
CREATE INDEX Comments_idx2 ON Comments (lower(updated), updated) WHERE "updated" IS NOT NULL;
CREATE VIEW `v_Comments0` AS SELECT "updated", "from" FROM Comments;
CREATE VIEW v_a1 AS SELECT t.e AS c0, u."CHECK" AS c1 FROM [a] AS t LEFT JOIN Comments AS u ON 1 = 1;
