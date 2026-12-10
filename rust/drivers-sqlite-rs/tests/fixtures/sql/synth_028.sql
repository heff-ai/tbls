CREATE TABLE notes (
  "y" REAL,
  body CHARACTER(20) NOT NULL UNIQUE,
  [z9] REAL,
  UNIQUE (z9, body)
);
CREATE INDEX notes_idx0 ON "notes" (lower(body)) WHERE body IS NOT NULL;
CREATE INDEX notes_idx1 ON notes (`body`);
CREATE INDEX notes_idx2 ON "notes" ("z9" COLLATE NOCASE);
CREATE TABLE "Ünï" (
  "type" double precision PRIMARY KEY NOT NULL,
  created INT,
  "CHECK" VARCHAR(10) REFERENCES "notes" ("z9"),
  name BOOLEAN REFERENCES notes (z9) ON DELETE RESTRICT,
  "from" NUMERIC,
  e double precision Check (created LIKE '%(%'),
  "user_id" NUMERIC,
  UNIQUE (name, `e`)
);
CREATE TABLE tags (
  "data" INTEGER PRIMARY KEY DESC,
  body INT,
  "x" DATETIME NOT NULL,
  CONSTRAINT tck CHECK ((data >= 0 AND data < 100)),
  FOREIGN KEY ("data") REFERENCES "Ünï"
) WITHOUT ROWID;
CREATE INDEX tags_idx0 ON tags ("data");
CREATE INDEX "tags_idx1" ON tags (lower("data"), "data");
CREATE INDEX `tags_idx2` ON [tags] ("x", `data`);
CREATE TABLE "t1" (post_id DECIMAL(10, 2) PRIMARY KEY CONSTRAINT ck CHECK (post_id IN (1, 2, 3)) REFERENCES tags ON DELETE SET DEFAULT,
	"名前" BLOB REFERENCES "Ünï" ([CHECK]),
	"from" VARCHAR(10),
	"col-1" NUMERIC GENERATED ALWAYS AS (post_id || ''),
	"código" VARCHAR(10),
	length REAL UNIQUE,
	UNIQUE ("名前", "código"),
	check ("código" IS NOT NULL),
	CONSTRAINT fk3 FOREIGN KEY (post_id, length) REFERENCES notes (z9, y)
) WITHOUT ROWID;
CREATE INDEX `t1_idx0` ON [t1] (lower("名前"), `名前`);
CREATE INDEX t1_idx1 ON [t1] ("código" ASC, length);
CREATE INDEX t1_idx2 ON t1 (length COLLATE NOCASE);
CREATE VIEW "v_tags0" AS WITH w AS (SELECT data AS k FROM tags) SELECT k FROM w;
