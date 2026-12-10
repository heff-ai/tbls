CREATE TABLE "tags" (
  "Order" INTEGER DEFAULT CURRENT_TIMESTAMP, "key" NOT NULL, check_col BOOLEAN NOT NULL, PRIMARY KEY (check_col, "Order"), check ("key" IN (1, 2, 3))
);
CREATE INDEX tags_idx0 ON "tags" ("Order");
CREATE INDEX `tags_idx1` ON tags ("key");
CREATE TABLE posts (
  "idx" INT PRIMARY KEY check
  (typeof("idx") = 'text'));
CREATE INDEX posts_idx0 ON posts ("idx");
CREATE INDEX posts_idx1 ON posts ("idx");
CREATE INDEX posts_idx2 ON posts (lower("idx")) WHERE "idx" IS NOT NULL;
CREATE TABLE `Comments` (
  [é] INTEGER PRIMARY KEY REFERENCES [posts]) STRICT;
CREATE INDEX Comments_idx0 ON "Comments" (`é` COLLATE NOCASE) WHERE "é" IS NOT NULL;
CREATE INDEX Comments_idx1 ON Comments ("é" DESC);
CREATE TABLE "テーブル" (id NUMERIC UNIQUE check	(abs(updated) < 5), "updated" varchar (255) DEFAULT (datetime('now')) COLLATE NOCASE, z9 NOT NULL DEFAULT TRUE UNIQUE, "value" INTEGER NOT NULL COLLATE NOCASE, PRIMARY KEY (updated, z9), UNIQUE (id, updated), CONSTRAINT fk3 FOREIGN KEY ("updated", value) REFERENCES [tags] (`Order`, "key") ON UPDATE RESTRICT);
CREATE INDEX "テーブル_idx0" ON "テーブル" (z9 ASC) WHERE z9 IS NOT NULL;
CREATE INDEX "テーブル_idx1" ON "テーブル" ([value] DESC) WHERE value IS NOT NULL;
CREATE INDEX "テーブル_idx2" ON [テーブル] (`z9`, [id]);
CREATE VIEW v_tags0 AS
  SELECT check_col, "Order", "key" FROM tags;
CREATE VIEW "v_posts1" AS SELECT `idx` FROM posts UNION ALL SELECT "idx" FROM posts;
CREATE VIEW v_tags2 AS SELECT "Order", "check_col", "key" FROM "tags";
CREATE TRIGGER trg_Comments AFTER INSERT ON "Comments" BEGIN SELECT 1; END;
