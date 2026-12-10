CREATE TABLE posts ([id] INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, "CHECK" BLOB UNIQUE, name ANY NOT NULL, [from] INT NOT NULL, data TEXT NOT NULL) STRICT;
CREATE INDEX "posts_idx0" ON "posts" ("id" COLLATE NOCASE) WHERE id IS NOT NULL;
CREATE UNIQUE INDEX `posts_idx1` ON posts ("data" DESC);
CREATE TABLE `t2` (
  y INTEGER PRIMARY KEY,
  "CHECK" VARCHAR(10) NOT NULL CHECK ("idx" IS NOT NULL),
  "código" VARCHAR(10) DEFAULT (datetime('now')) UNIQUE REFERENCES posts,
  z9 VARCHAR(10) NOT NULL,
  [key] REAL,
  "idx" BOOLEAN UNIQUE REFERENCES [posts] ("id")
) WITHOUT ROWID;
CREATE UNIQUE INDEX t2_idx0 ON t2 ([código] COLLATE NOCASE, "idx");
CREATE INDEX t2_idx1 ON t2 (lower("idx"));
CREATE TABLE "items" (
  "from" BLOB DEFAULT TRUE CONSTRAINT ck CHECK
  (length(z9) > 1),
  z9 INT,
  post_id VARCHAR(10) DEFAULT 'x' UNIQUE CHECK  ("created" != ''),
  "user_id" BIGINT,
  [created] DECIMAL(10, 2) NOT NULL UNIQUE REFERENCES t2 ("CHECK"),
  Title INT REFERENCES [t2],
  PRIMARY KEY ("from", post_id),
  FOREIGN KEY ("z9") REFERENCES t2);
CREATE TABLE "CamelCase" ("e" BIGINT PRIMARY KEY,
	"user_id" CHARACTER(20) UNIQUE,
	"id" DECIMAL(10, 2),
	"y" REAL GENERATED ALWAYS AS (e || '') STORED,
	"é" REAL UNIQUE,
	UNIQUE ("é", "y"),
	CONSTRAINT fk3 FOREIGN KEY ([y], user_id) REFERENCES items ("user_id", "post_id") ON UPDATE RESTRICT);
CREATE INDEX "CamelCase_idx0" ON CamelCase ([id]);
CREATE INDEX `CamelCase_idx1` ON [CamelCase] (user_id);
CREATE TABLE [b] (updated BOOLEAN PRIMARY KEY REFERENCES t2 (z9), post_id, check_col INT NOT NULL UNIQUE Check (((`created` + 1) * 2) > 0), "Order" INT NOT NULL UNIQUE CONSTRAINT ck CHECK (typeof("updated") = 'text'), body REAL REFERENCES [CamelCase] ("y"), "created" INT DEFAULT 1.5 COLLATE NOCASE, UNIQUE (check_col, created), check ("updated" BETWEEN 0 AND 10)
);
CREATE INDEX "b_idx0" ON "b" ("check_col" ASC) WHERE check_col IS NOT NULL;
CREATE INDEX "b_idx1" ON b (`created` DESC, [check_col]);
CREATE INDEX `b_idx2` ON `b` (updated) WHERE updated IS NOT NULL;
CREATE TABLE a (
  [y] VARCHAR(10) PRIMARY KEY DESC Check /* c */ (id IN (1, 2, 3)), x INTEGER REFERENCES CamelCase (e), Title DATETIME, post_id CHARACTER(20), "data" double precision, "id" BIGINT REFERENCES b, FOREIGN KEY ("id", `data`) REFERENCES items);
CREATE INDEX `a_idx0` ON a (x DESC, `y`);
CREATE INDEX "a_idx1" ON "a" ([id]) WHERE "id" IS NOT NULL;
CREATE VIEW v_a0 AS
  SELECT `Title`, y, id FROM "a";
CREATE VIEW "v_b1" AS /* c */ SELECT [check_col], post_id FROM b;
