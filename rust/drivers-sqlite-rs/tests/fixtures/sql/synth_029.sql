-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE "orders" ("col-1" INT PRIMARY KEY,
  "a b" INT UNIQUE,
  x INT DEFAULT '',
  y TEXT,
  length BLOB DEFAULT 'it''s',
  UNIQUE ([col-1], length)) STRICT;
CREATE UNIQUE INDEX orders_idx0 ON orders ("a b" ASC, [col-1]);
CREATE TABLE snake_case_t (
  `check_col` INTEGER UNIQUE, "body" REAL NOT NULL DEFAULT 0, PRIMARY KEY ([check_col], "body")
);
CREATE INDEX snake_case_t_idx0 ON snake_case_t ([body] DESC, check_col);
CREATE TABLE CamelCase (
  length BOOLEAN PRIMARY KEY Check /* c */ (length(body) > 5),
	`check_col` DATETIME GENERATED ALWAYS AS (length || ''),
	post_id NUMERIC GENERATED ALWAYS AS ("length" || '') VIRTUAL,
	body BIGINT,
	`x` BOOLEAN,
	"updated" INTEGER check  (updated > 0),
	y BIGINT Check (post_id > 0) REFERENCES `snake_case_t` (body) ON DELETE SET NULL
) WITHOUT ROWID;
CREATE TABLE docs (
  [key] NUMERIC PRIMARY KEY NOT NULL, length REAL NOT NULL, CHECK (length(length) > 3));
CREATE INDEX docs_idx0 ON [docs] ("key" DESC);
CREATE UNIQUE INDEX docs_idx1 ON docs (`length`) WHERE length IS NOT NULL;
CREATE UNIQUE INDEX [docs_idx2] ON docs (lower("key"));
CREATE VIEW v_CamelCase0 AS -- c
  SELECT t.length AS c0, u.[key] AS c1 FROM `CamelCase` AS t  LEFT JOIN "docs" AS u ON 1 = 1;
CREATE VIEW `v_docs1` AS  SELECT t."key" AS c0, u."col-1" AS c1 FROM [docs] AS t /* c */ LEFT JOIN "orders" AS u ON 1 = 1;
CREATE TRIGGER trg_snake_case_t AFTER INSERT ON "snake_case_t" BEGIN SELECT 1; END;
