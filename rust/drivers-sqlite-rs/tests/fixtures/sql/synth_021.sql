-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "posts" (
  "type" BLOB PRIMARY KEY DESC, `名前` NUMERIC, "é" INTEGER, "idx" varchar (255) UNIQUE, "ü" BIGINT NOT NULL UNIQUE COLLATE NOCASE, "código" CHARACTER(20) NOT NULL, "col-1" DECIMAL(10, 2) DEFAULT (1 + 2) check ("idx" != ''), UNIQUE ("é", "col-1")
) WITHOUT ROWID;
CREATE INDEX posts_idx0 ON [posts] ("ü") WHERE "ü" IS NOT NULL;
CREATE UNIQUE INDEX posts_idx1 ON posts ("ü");
CREATE VIEW v_posts0 AS -- c
  SELECT "idx", "type", "col-1", "ü", "código", "é" FROM posts;
CREATE VIEW `v_posts1` AS SELECT "código" FROM posts;
