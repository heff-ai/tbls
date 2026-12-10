-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE logs (
  x NUMERIC PRIMARY KEY DESC UNIQUE,
	"CHECK" double precision NOT NULL DEFAULT 'it''s' UNIQUE,
	"id" DECIMAL(10, 2) UNIQUE COLLATE NOCASE,
	`length` REAL UNIQUE,
	"Order" double precision NOT NULL DEFAULT TRUE,
	"código" TEXT NOT NULL COLLATE NOCASE,
	status NUMERIC);
CREATE INDEX "logs_idx0" ON logs (lower("código"), "código");
CREATE TABLE [a] ("Title" DATETIME NOT NULL UNIQUE,
	"名前" INTEGER NOT NULL,
	"id" double precision DEFAULT -1 REFERENCES `logs`,
	status VARCHAR(10),
	body TEXT NOT NULL UNIQUE,
	PRIMARY KEY ([Title], body)
);
CREATE INDEX "a_idx0" ON [a] ("名前" COLLATE NOCASE);
CREATE INDEX a_idx1 ON "a" (`名前`);
CREATE INDEX a_idx2 ON a ([body]);
CREATE TABLE "テーブル" (
  "type", id DECIMAL(10, 2) UNIQUE REFERENCES "a" (status), length DECIMAL(10, 2) NOT NULL DEFAULT 1 UNIQUE REFERENCES a (status), UNIQUE ("type", [id]), check (((id + 1) * 2) > 0), CONSTRAINT fk2 FOREIGN KEY (length, "id") REFERENCES "logs" (status, "Order"));
CREATE VIEW "v_a0" AS /* c */ SELECT t.[Title] AS c0, u.[type] AS c1 FROM a AS t	LEFT JOIN "テーブル" AS u ON 1 = 1;
CREATE VIEW v_logs1 AS SELECT t.x AS c0, u.`Title` AS c1 FROM logs AS t
  LEFT JOIN "a" AS u ON 1 = 1;
CREATE VIEW [v_a2] AS SELECT [status], "名前", "Title" FROM "a";
