-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "logs" (
  Title DECIMAL(10, 2) PRIMARY KEY DESC NOT NULL UNIQUE COLLATE NOCASE, "type" TEXT NOT NULL, amount CHECK	((("type" + 1) * 2) > 0), CONSTRAINT tck CHECK (`type` LIKE '%(%'));
CREATE TABLE users (
  "Order" BLOB PRIMARY KEY CHECK	("Order" BETWEEN 0 AND 10), "type" BOOLEAN DEFAULT (datetime('now')) UNIQUE COLLATE NOCASE, "idx" INT UNIQUE COLLATE NOCASE, `id` VARCHAR(10) NOT NULL, "CHECK" TEXT DEFAULT 1.5, [status] BIGINT, x INTEGER Check	(length([CHECK]) > 9), check (`idx` IN (1, 2, 3))
);
CREATE TABLE CamelCase ("idx" BOOLEAN DEFAULT '',
  [key] INTEGER,
  "from" INTEGER GENERATED ALWAYS AS ("idx" || '') VIRTUAL,
  "amount" varchar (255) DEFAULT 1.5 check
  ((amount >= 0 AND amount < 100)),
  "CHECK" DATETIME DEFAULT (datetime('now')),
  x REAL NOT NULL DEFAULT TRUE,
  body CHARACTER(20) NOT NULL,
  PRIMARY KEY ([amount], "idx")
);
CREATE INDEX CamelCase_idx0 ON CamelCase (`x`) WHERE "x" IS NOT NULL;
CREATE VIEW [v_CamelCase0] AS
  SELECT x, "key", "CHECK", "idx", [body], amount, "from" FROM CamelCase;
CREATE VIEW v_logs1 AS SELECT [Title] FROM "logs";
CREATE VIEW v_logs2 AS  SELECT t.`Title` AS c0, u."idx" AS c1 FROM logs AS t LEFT JOIN CamelCase AS u ON 1 = 1;
