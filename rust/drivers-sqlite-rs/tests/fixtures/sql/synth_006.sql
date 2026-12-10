CREATE TABLE a ([user_id] BIGINT PRIMARY KEY
);
CREATE INDEX a_idx0 ON a (lower(user_id), [user_id]);
CREATE INDEX a_idx1 ON a (lower(user_id), user_id);
CREATE TABLE t1 (x INT REFERENCES a ("user_id"),
  CHECK (`x` LIKE '%(%')
) STRICT;
CREATE TABLE Comments (
  z9 REAL PRIMARY KEY NOT NULL, "key" BLOB NOT NULL DEFAULT (datetime('now')), CONSTRAINT fk2 FOREIGN KEY (`key`) REFERENCES t1 (x) ON UPDATE SET NULL) STRICT;
CREATE INDEX Comments_idx0 ON "Comments" ("key" COLLATE NOCASE);
CREATE INDEX `Comments_idx1` ON `Comments` (lower("z9"), z9);
CREATE TABLE snake_case_t ([from] INT PRIMARY KEY,
  "value" TEXT,
  [name] VARCHAR(10) NOT NULL DEFAULT 0,
  "ü" DATETIME DEFAULT '<&>' Check /* c */ (length([from]) > 5) REFERENCES t1 (x) ON DELETE NO ACTION,
  `status` NUMERIC DEFAULT 0);
CREATE INDEX `snake_case_t_idx0` ON "snake_case_t" (status ASC);
