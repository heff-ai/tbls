CREATE TABLE [t2] (
  `id` INTEGER NOT NULL Check (abs(`a b`) < 5),
  "a b" double precision,
  PRIMARY KEY ("a b", id));
CREATE INDEX t2_idx0 ON [t2] (lower("a b")) WHERE "a b" IS NOT NULL;
CREATE UNIQUE INDEX "t2_idx1" ON t2 (lower("a b")) WHERE "a b" IS NOT NULL;
CREATE INDEX t2_idx2 ON t2 ("id");
CREATE TABLE tags (
  z9 BOOLEAN PRIMARY KEY NOT NULL,
	[idx] varchar (255),
	[post_id] REAL check /* c */ ((post_id >= 0 AND post_id < 100)),
	[name] INTEGER DEFAULT NULL,
	check (post_id > 0));
CREATE INDEX tags_idx0 ON tags (post_id ASC);
CREATE TABLE "Comments" (`updated` TEXT PRIMARY KEY CHECK (y BETWEEN 0 AND 10),
  "key" INTEGER NOT NULL UNIQUE,
  "y" INTEGER,
  "value" REAL,
  "Order" REAL REFERENCES tags ("idx") ON DELETE SET NULL,
  "名前" TEXT CONSTRAINT ck CHECK	("Order" IS NOT NULL),
  "CHECK" BLOB) STRICT;
CREATE UNIQUE INDEX Comments_idx0 ON Comments ("y");
CREATE TABLE "notes" (
  "col-1" double precision PRIMARY KEY DESC NOT NULL, "ü", CHECK (abs([ü]) < 5)
);
CREATE INDEX notes_idx0 ON notes ([col-1] ASC);
CREATE INDEX notes_idx1 ON [notes] ("ü" COLLATE NOCASE, "col-1") WHERE "ü" IS NOT NULL;
CREATE VIEW `v_tags0` AS SELECT z9, "name", "post_id", "idx" FROM tags;
CREATE VIEW v_t21 AS	SELECT t.[id] AS c0, u.updated AS c1 FROM t2 AS t -- c
  LEFT JOIN "Comments" AS u ON 1 = 1;
CREATE VIEW "v_t22" AS  SELECT t."id" AS c0, u."updated" AS c1 FROM t2 AS t LEFT JOIN Comments AS u ON 1 = 1;
