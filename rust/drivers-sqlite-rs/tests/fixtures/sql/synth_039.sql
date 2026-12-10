CREATE TABLE users ("idx" REAL PRIMARY KEY NOT NULL, "z9" DECIMAL(10, 2) DEFAULT 1, "código" double precision NOT NULL, "type" INT CONSTRAINT ck CHECK
  (z9 IN (1, 2, 3)), "value" varchar (255) DEFAULT 'x', CHECK ((`idx` >= 0 AND `idx` < 100))
);
CREATE UNIQUE INDEX [users_idx0] ON `users` (z9);
CREATE TABLE "a" (
  [status] INT NOT NULL COLLATE NOCASE,
  name REAL,
  "código" ANY COLLATE NOCASE,
  "Order" REAL NOT NULL,
  e INT,
  "amount" TEXT) STRICT;
CREATE UNIQUE INDEX a_idx0 ON [a] ("Order" COLLATE NOCASE, amount);
CREATE INDEX "a_idx1" ON "a" ([e] COLLATE NOCASE) WHERE e IS NOT NULL;
CREATE TABLE logs (
  `é` NUMERIC NOT NULL CONSTRAINT ck CHECK	(id
    > 0) REFERENCES a (name), [id] TEXT NOT NULL DEFAULT 1.5, "key" BIGINT NOT NULL);
CREATE INDEX logs_idx0 ON logs ([id] COLLATE NOCASE, "é");
