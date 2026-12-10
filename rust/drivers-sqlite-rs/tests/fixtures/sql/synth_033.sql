-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE "Comments" (`length` BLOB PRIMARY KEY,
  x,
  created TEXT,
  "type" REAL GENERATED ALWAYS AS (length || '') VIRTUAL,
  [a b] REAL,
  "e" DATETIME UNIQUE check -- c
  (length != ''),
  "name" REAL check (created
    > 0),
  UNIQUE (name, "created")
);
CREATE INDEX "Comments_idx0" ON Comments ("type" COLLATE NOCASE, "name") WHERE "type" IS NOT NULL;
CREATE INDEX "Comments_idx1" ON "Comments" (name);
CREATE UNIQUE INDEX [Comments_idx2] ON Comments (`length` COLLATE NOCASE, "e");
CREATE TABLE "t2" ("código" INT PRIMARY KEY UNIQUE REFERENCES Comments (x),
  "é" TEXT COLLATE NOCASE,
  UNIQUE (`código`, "é"));
CREATE UNIQUE INDEX [t2_idx0] ON "t2" (`é` COLLATE NOCASE);
CREATE INDEX t2_idx1 ON t2 (lower("código"), "código");
CREATE INDEX t2_idx2 ON t2 ("código");
