CREATE TABLE docs (length BOOLEAN PRIMARY KEY NOT NULL,
  amount NOT NULL DEFAULT '',
  data TEXT,
  "é" NUMERIC NOT NULL,
  "Order" double precision,
  status DATETIME NOT NULL,
  "código" CHARACTER(20)
);
CREATE UNIQUE INDEX "docs_idx0" ON `docs` (lower(status), status);
CREATE TABLE users (
  [x] INT PRIMARY KEY DESC,
	"value" BOOLEAN,
	"idx" BLOB DEFAULT 1 check	((([Order] + 1) * 2) > 0),
	"código" DECIMAL(10, 2) REFERENCES docs ("é") ON DELETE NO ACTION,
	name REAL DEFAULT NULL,
	`Order` double precision,
	CHECK ("idx" IN (1, 2, 3)),
	FOREIGN KEY ("idx") REFERENCES docs
);
CREATE TABLE Comments (
  [z9] NUMERIC PRIMARY KEY, [amount] BLOB UNIQUE
);
CREATE INDEX Comments_idx0 ON "Comments" (z9 DESC);
CREATE INDEX Comments_idx1 ON Comments (z9, amount);
CREATE INDEX [Comments_idx2] ON "Comments" (lower(amount));
CREATE TABLE [Ünï] (
  data VARCHAR(10) PRIMARY KEY UNIQUE);
CREATE TABLE a (body PRIMARY KEY, "名前" VARCHAR(10) CONSTRAINT ck CHECK	("updated" IS NOT NULL), "código" REAL NOT NULL, "updated" CHARACTER(20) DEFAULT 0, CONSTRAINT fk4 FOREIGN KEY ("名前", "código") REFERENCES docs ("Order", data) MATCH SIMPLE) WITHOUT ROWID;
CREATE INDEX [a_idx0] ON a (body, "código");
CREATE UNIQUE INDEX "a_idx1" ON a ("código" COLLATE NOCASE, body);
CREATE VIEW "v_users0" AS SELECT "idx", x, "código", "Order", "value" FROM users;
