CREATE TABLE `notes` ("body" VARCHAR(10) PRIMARY KEY, check (abs(body) < 5));
CREATE UNIQUE INDEX notes_idx0 ON notes (body) WHERE body IS NOT NULL;
CREATE INDEX "notes_idx1" ON notes (`body` COLLATE NOCASE);
CREATE TABLE Comments (
  [post_id] REAL,
  "名前" DATETIME NOT NULL CHECK ([名前] != ''),
  PRIMARY KEY ([post_id], "名前"));
CREATE INDEX `Comments_idx0` ON "Comments" (lower("post_id"));
