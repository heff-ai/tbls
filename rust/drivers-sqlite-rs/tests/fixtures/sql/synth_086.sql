CREATE TABLE Comments (
  [y] CHARACTER(20) DEFAULT '日本',
	body BIGINT DEFAULT 1 Check
  ("body" BETWEEN 0 AND 10),
	`CHECK`,
	data varchar (255),
	e INTEGER,
	PRIMARY KEY (body, e)
);
CREATE UNIQUE INDEX Comments_idx0 ON `Comments` ([body]);
CREATE INDEX Comments_idx1 ON `Comments` ("e" DESC, [CHECK]);
CREATE INDEX Comments_idx2 ON `Comments` ([body] ASC, "y");
CREATE TABLE "notes" (
  user_id BOOLEAN PRIMARY KEY,
	[z9] REAL COLLATE NOCASE,
	"a b" double precision NOT NULL UNIQUE,
	check_col CHARACTER(20) NOT NULL CONSTRAINT ck CHECK /* c */ ("type" LIKE '%(%'),
	"type" VARCHAR(10) DEFAULT (datetime('now')) COLLATE NOCASE,
	check (("z9" >= 0 AND "z9" < 100))) WITHOUT ROWID;
CREATE VIEW v_Comments0 AS /* c */ SELECT e, "y", "body" FROM "Comments";
