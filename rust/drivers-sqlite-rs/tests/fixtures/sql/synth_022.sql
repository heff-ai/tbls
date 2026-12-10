-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE `テーブル` ("idx" INT PRIMARY KEY,
	id BLOB NOT NULL DEFAULT -1 UNIQUE,
	name REAL NOT NULL,
	"é" CHARACTER(20),
	"type" BLOB UNIQUE COLLATE NOCASE,
	created CHARACTER(20));
CREATE INDEX "テーブル_idx0" ON "テーブル" ([id] ASC, "é");
CREATE UNIQUE INDEX "テーブル_idx1" ON "テーブル" (created);
CREATE INDEX "テーブル_idx2" ON "テーブル" ("é" DESC, id);
CREATE TABLE items ("é" INTEGER PRIMARY KEY AUTOINCREMENT,
  "código" BOOLEAN NOT NULL,
  `data` double precision,
  `body`);
CREATE INDEX items_idx0 ON items (data);
CREATE UNIQUE INDEX items_idx1 ON items ("é") WHERE "é" IS NOT NULL;
CREATE INDEX items_idx2 ON "items" (data);
CREATE TABLE [t1] (
  [x] CHARACTER(20) PRIMARY KEY NOT NULL, "from" BOOLEAN DEFAULT 'it''s', length BIGINT DEFAULT TRUE, "e" INT NOT NULL);
CREATE TABLE a (
  "key" ANY PRIMARY KEY, `é` INT DEFAULT (1 + 2) REFERENCES t1 (length) ON DELETE SET NULL, amount ANY UNIQUE, "post_id" INTEGER UNIQUE) STRICT;
CREATE TRIGGER "trg_テーブル" AFTER INSERT ON "テーブル" BEGIN SELECT 1; END;
CREATE VIRTUAL TABLE "fts_5" USING fts4(a, b);
