CREATE TABLE "hyphen-t" ("é" ANY PRIMARY KEY NOT NULL,
  z9 REAL NOT NULL,
  [x] INTEGER NOT NULL,
  "data" BLOB DEFAULT NULL,
  [key] INTEGER DEFAULT -1,
  post_id BLOB DEFAULT TRUE Check /* c */ ("é" != '')) STRICT;
CREATE INDEX hyphen_t_idx0 ON "hyphen-t" (z9 ASC, "é") WHERE `z9` IS NOT NULL;
CREATE INDEX `hyphen_t_idx1` ON "hyphen-t" (z9 ASC);
CREATE INDEX "hyphen_t_idx2" ON "hyphen-t" (lower([é]));
CREATE TABLE a (
  check_col DATETIME PRIMARY KEY,
  updated REAL NOT NULL,
  CHECK (("check_col" >= 0 AND "check_col" < 100)));
CREATE INDEX a_idx0 ON "a" (check_col ASC, updated);
CREATE INDEX a_idx1 ON "a" ("updated" COLLATE NOCASE, "check_col");
CREATE INDEX `a_idx2` ON `a` (updated);
CREATE VIEW "v_a0" AS /* c */ SELECT t.check_col AS c0, u."é" AS c1 FROM a AS t LEFT JOIN "hyphen-t" AS u ON 1 = 1;
CREATE VIEW "v_a1" AS -- c
  WITH w AS (SELECT check_col AS k FROM a) SELECT k FROM w;
