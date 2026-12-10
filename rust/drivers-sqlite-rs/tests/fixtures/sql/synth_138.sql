-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "posts" (
  `created` INT PRIMARY KEY COLLATE NOCASE,
  body NUMERIC Check /* c */ (`created` BETWEEN 0 AND 10) COLLATE NOCASE
);
CREATE INDEX posts_idx0 ON posts (created) WHERE "created" IS NOT NULL;
CREATE INDEX `posts_idx1` ON "posts" (lower(created), "created");
CREATE INDEX [posts_idx2] ON posts (`created`) WHERE created IS NOT NULL;
CREATE TABLE "hyphen-t" ("col-1" CHARACTER(20) PRIMARY KEY);
CREATE UNIQUE INDEX hyphen_t_idx0 ON "hyphen-t" (`col-1` COLLATE NOCASE) WHERE [col-1] IS NOT NULL;
CREATE TABLE logs ("type" DECIMAL(10, 2) PRIMARY KEY,
  [z9] TEXT REFERENCES posts (`created`) ON DELETE RESTRICT,
  "y" BOOLEAN,
  length CHARACTER(20) REFERENCES posts (body),
  "CHECK" REAL,
  amount NUMERIC NOT NULL DEFAULT '日本'
);
CREATE INDEX logs_idx0 ON "logs" ("CHECK" ASC) WHERE "CHECK" IS NOT NULL;
CREATE TRIGGER "trg_logs" AFTER INSERT ON logs BEGIN SELECT 1; END;
