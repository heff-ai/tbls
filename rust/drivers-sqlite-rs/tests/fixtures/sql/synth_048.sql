-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "logs" (
  "length" INT DEFAULT CURRENT_TIMESTAMP, `amount` INT DEFAULT CURRENT_TIMESTAMP, [key] BOOLEAN
);
CREATE INDEX logs_idx0 ON `logs` ("length" DESC);
CREATE UNIQUE INDEX `logs_idx1` ON "logs" (`key` COLLATE NOCASE);
CREATE UNIQUE INDEX "logs_idx2" ON logs ("key" ASC, "length");
CREATE TABLE "Ünï" (
  "body" double precision PRIMARY KEY DESC,
  "é" NUMERIC UNIQUE,
  z9 DECIMAL(10, 2) DEFAULT '<&>' CHECK (z9 BETWEEN 0 AND 10) REFERENCES logs ([length]),
  "Order" DECIMAL(10, 2) CHECK	(((z9 + 1) * 2) > 0),
  data VARCHAR(10) GENERATED ALWAYS AS ("body" || '') VIRTUAL,
  "ü" INT UNIQUE
);
CREATE VIEW "v_Ünï0" AS /* c */ SELECT t.[body] AS c0, u."length" AS c1 FROM "Ünï" AS t
  LEFT JOIN "logs" AS u ON 1 = 1;
CREATE VIEW "v_logs1" AS SELECT t.length AS c0, u.body AS c1 FROM "logs" AS t /* c */ LEFT JOIN "Ünï" AS u ON 1 = 1;
CREATE VIRTUAL TABLE fts_3 USING fts3(a, b);
