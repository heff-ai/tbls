-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE [users] ("type" BIGINT PRIMARY KEY DESC,
  [x] NUMERIC,
  [updated] DECIMAL(10, 2) DEFAULT 'it''s' UNIQUE check	("ü" BETWEEN 0 AND 10),
  y DECIMAL(10, 2) NOT NULL DEFAULT 0,
  "body" TEXT NOT NULL COLLATE NOCASE,
  data TEXT UNIQUE check (y != '') COLLATE NOCASE,
  "ü"
);
CREATE INDEX "users_idx0" ON users ("body" DESC);
CREATE INDEX users_idx1 ON "users" ([type] COLLATE NOCASE);
CREATE TABLE items (Title DEFAULT '日本' CONSTRAINT ck CHECK  (((Title + 1) * 2) > 0)
);
CREATE TABLE `Ünï` (
  "ü" DECIMAL(10, 2) PRIMARY KEY, updated DATETIME GENERATED ALWAYS AS ("ü" || ''), "Order" REAL CONSTRAINT ck CHECK /* c */ (("ü" >= 0 AND "ü" < 100)), UNIQUE ("ü", updated));
CREATE INDEX "Ünï_idx0" ON "Ünï" ("ü" ASC);
CREATE UNIQUE INDEX "Ünï_idx1" ON `Ünï` ([Order]);
CREATE TABLE logs (
  "post_id" varchar (255) NOT NULL COLLATE NOCASE, "from" varchar (255) COLLATE NOCASE, "status" VARCHAR(10) REFERENCES "Ünï" ("updated") ON DELETE RESTRICT, "type" INTEGER
);
CREATE INDEX logs_idx0 ON logs ("type" COLLATE NOCASE, [from]);
CREATE VIEW [v_logs0] AS WITH w AS (SELECT [post_id] AS k FROM logs) SELECT k FROM w;
