CREATE TABLE t2 ("key" DATETIME PRIMARY KEY DESC check (abs("key") < 5)
);
CREATE INDEX "t2_idx0" ON "t2" (lower("key"));
CREATE INDEX `t2_idx1` ON t2 ("key") WHERE "key" IS NOT NULL;
CREATE INDEX t2_idx2 ON "t2" (lower([key]), "key");
CREATE TABLE "Comments" (
  "ü" CHARACTER(20) Check ("ü" != '') REFERENCES t2 (`key`)
);
CREATE INDEX Comments_idx0 ON "Comments" ("ü");
CREATE TABLE `logs` ([名前] INTEGER PRIMARY KEY NOT NULL, user_id REAL check  ("名前" IN (1, 2, 3)), "from" INT CHECK -- c
  (abs("user_id") < 5), CONSTRAINT tck CHECK ("名前" > 0)) STRICT;
CREATE VIEW v_Comments0 AS SELECT "ü" FROM "Comments" UNION ALL SELECT "ü" FROM Comments;
