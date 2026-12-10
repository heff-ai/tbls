CREATE TABLE [テーブル] (
  "body" INT PRIMARY KEY, value REAL, "z9" REAL, id TEXT DEFAULT TRUE, "CHECK" INTEGER, length ANY, CONSTRAINT tck CHECK (value IN (1, 2, 3))
) STRICT;
CREATE INDEX "テーブル_idx0" ON `テーブル` (body COLLATE NOCASE, id) WHERE `body` IS NOT NULL;
CREATE TABLE `b` (
  "name" INT, [idx] DECIMAL(10, 2) CONSTRAINT ck CHECK ((check_col >= 0 AND check_col < 100)) COLLATE NOCASE, length BOOLEAN NOT NULL DEFAULT 1 REFERENCES "テーブル" ("CHECK") ON DELETE SET DEFAULT, `CHECK` BLOB, "código" DECIMAL(10, 2), "check_col" VARCHAR(10) DEFAULT CURRENT_TIMESTAMP, y double precision NOT NULL DEFAULT 'it''s' UNIQUE, PRIMARY KEY (length, check_col));
CREATE TABLE `t2` ([CHECK] NUMERIC NOT NULL, name INTEGER DEFAULT '<&>' UNIQUE, "código" BIGINT DEFAULT TRUE, amount INTEGER NOT NULL DEFAULT 1, id double precision NOT NULL REFERENCES b (check_col), data varchar (255) REFERENCES b ("check_col") ON DELETE CASCADE, "key" VARCHAR(10) NOT NULL
);
CREATE INDEX t2_idx0 ON `t2` (data) WHERE `data` IS NOT NULL;
CREATE INDEX [t2_idx1] ON t2 ("data" DESC);
CREATE TABLE `users` ("名前" DECIMAL(10, 2) DEFAULT 0,
  `user_id` TEXT DEFAULT 'x' REFERENCES t2 (`name`) ON DELETE CASCADE,
  updated DATETIME DEFAULT TRUE,
  "col-1" NOT NULL DEFAULT TRUE,
  UNIQUE ("col-1", user_id)
);
CREATE TABLE "docs" (
  value INTEGER PRIMARY KEY NOT NULL,
	"col-1" UNIQUE CONSTRAINT ck CHECK -- c
  ("código" IN (1, 2, 3)),
	[código] varchar (255),
	"a b" BIGINT CONSTRAINT ck CHECK ("a b" > 0)
);
CREATE INDEX `docs_idx0` ON `docs` (lower("código"), "código");
CREATE INDEX `docs_idx1` ON docs ("value") WHERE value IS NOT NULL;
CREATE INDEX docs_idx2 ON "docs" (`a b`) WHERE "a b" IS NOT NULL;
CREATE VIEW "v_users0" AS SELECT t."名前" AS c0, u.[name] AS c1 FROM [users] AS t -- c
  LEFT JOIN b AS u ON 1 = 1;
CREATE VIEW `v_docs1` AS SELECT value FROM docs UNION ALL SELECT "value" FROM "docs";
CREATE VIEW v_users2 AS  SELECT t.`名前` AS c0, u.[name] AS c1 FROM users AS t	LEFT JOIN b AS u ON 1 = 1;
