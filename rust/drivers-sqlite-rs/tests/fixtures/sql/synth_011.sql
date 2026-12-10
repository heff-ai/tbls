CREATE TABLE a ("é" NUMERIC PRIMARY KEY DESC,
	`post_id` NUMERIC,
	x BOOLEAN NOT NULL);
CREATE INDEX a_idx0 ON a ("x" ASC, "é") WHERE x IS NOT NULL;
CREATE TABLE tags (
  "value" REAL PRIMARY KEY,
	"check_col" BLOB DEFAULT 'it''s',
	[data] INT DEFAULT -1 REFERENCES a ([é]),
	UNIQUE (data, `check_col`),
	FOREIGN KEY (data) REFERENCES `a`) STRICT;
CREATE INDEX `tags_idx0` ON "tags" (lower(value));
CREATE INDEX tags_idx1 ON "tags" (check_col COLLATE NOCASE, data);
CREATE TABLE [CamelCase] ("z9" TEXT DEFAULT 0,
  "length" REAL,
  name TEXT NOT NULL UNIQUE REFERENCES "tags",
  PRIMARY KEY ("z9", "name")
) STRICT;
CREATE VIEW "v_tags0" AS SELECT value FROM `tags` UNION ALL SELECT value FROM tags;
CREATE VIEW v_tags1 AS
  WITH w AS (SELECT value AS k FROM tags) SELECT k FROM w;
CREATE VIEW "v_a2" AS -- c
  SELECT "é" FROM `a` UNION ALL SELECT "é" FROM [a];
