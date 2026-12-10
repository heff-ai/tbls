-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "notes" ("CHECK" BOOLEAN COLLATE NOCASE,
  `y` DATETIME DEFAULT X'00' CHECK  (y > 0),
  status VARCHAR(10) DEFAULT X'00' UNIQUE,
  x REAL Check  (`CHECK` IS NOT NULL),
  "a b" BIGINT,
  "key" INTEGER Check  ((("CHECK" + 1) * 2) > 0),
  "Order" BLOB DEFAULT 'it''s'
);
CREATE INDEX notes_idx0 ON "notes" ("CHECK" ASC);
CREATE INDEX notes_idx1 ON `notes` (`a b`, [y]);
CREATE INDEX notes_idx2 ON notes (lower("Order"), "Order");
CREATE TABLE "hyphen-t" ("é" REAL PRIMARY KEY, "from" TEXT NOT NULL DEFAULT TRUE, Title REAL Check
  ((("from" + 1) * 2) > 0));
CREATE TABLE snake_case_t (
  "名前" NUMERIC PRIMARY KEY NOT NULL,
  "ü" DECIMAL(10, 2) CONSTRAINT ck CHECK ("é" IN (1, 2, 3)),
  length TEXT NOT NULL DEFAULT '日本',
  "é" BLOB,
  [updated] INT DEFAULT '日本' check ("length" IN (1, 2, 3)),
  "type" INTEGER NOT NULL COLLATE NOCASE REFERENCES "hyphen-t" ("from"),
  check (updated > 0));
CREATE INDEX snake_case_t_idx0 ON `snake_case_t` ("é", "ü");
CREATE INDEX snake_case_t_idx1 ON snake_case_t (`é`);
CREATE TABLE tags (length INTEGER PRIMARY KEY,
	data double precision NOT NULL DEFAULT 1 UNIQUE Check -- c
  (`data` IN (1, 2, 3)),
	`e` TEXT NOT NULL REFERENCES snake_case_t ("é"),
	CONSTRAINT tck CHECK (data IS NOT NULL));
CREATE TABLE b (Title BIGINT NOT NULL,
	post_id DATETIME DEFAULT -1 check /* c */ (abs(Title) < 5),
	created INTEGER DEFAULT NULL CONSTRAINT ck CHECK (created LIKE '%(%'),
	"user_id" CHARACTER(20),
	UNIQUE (post_id, created));
CREATE INDEX b_idx0 ON b (lower([post_id]), post_id);
CREATE INDEX b_idx1 ON `b` ([post_id], Title) WHERE "post_id" IS NOT NULL;
CREATE INDEX b_idx2 ON b (lower("post_id"));
CREATE TABLE Comments ("y" double precision PRIMARY KEY,
	[Title] DECIMAL(10, 2),
	"a b" REFERENCES "hyphen-t" ([é]),
	"ü" BLOB DEFAULT 1.5 REFERENCES b (`post_id`),
	"check_col" INTEGER NOT NULL,
	"name" INTEGER DEFAULT 'x',
	data TEXT
);
CREATE VIEW v_snake_case_t0 AS SELECT updated FROM "snake_case_t";
