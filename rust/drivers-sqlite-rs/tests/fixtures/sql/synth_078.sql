CREATE TABLE [t2] (
  amount INT PRIMARY KEY,
  "ü" VARCHAR(10) DEFAULT 'it''s' CHECK  (`body`
    > 0),
  body TEXT,
  "col-1" TEXT DEFAULT NULL COLLATE NOCASE,
  length DECIMAL(10, 2) GENERATED ALWAYS AS (`amount` || '') STORED,
  "name" REAL DEFAULT NULL,
  [user_id] NUMERIC DEFAULT '<&>',
  UNIQUE ([user_id], amount));
CREATE TABLE "posts" ("ü" BOOLEAN NOT NULL DEFAULT NULL CHECK -- c
  (("ü" >= 0 AND "ü" < 100)));
