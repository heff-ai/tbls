CREATE TABLE `b` ("código" NUMERIC NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "status" CHARACTER(20) DEFAULT '',
  "名前" DATETIME NOT NULL,
  amount INTEGER GENERATED ALWAYS AS ("código" || '') STORED,
  "y" double precision,
  "created" CHARACTER(20) DEFAULT CURRENT_TIMESTAMP,
  length NOT NULL,
  PRIMARY KEY (`código`, "y"),
  UNIQUE ([código], y)) WITHOUT ROWID;
CREATE TABLE notes (
  y double precision DEFAULT 'it''s' UNIQUE,
	user_id CHARACTER(20) NOT NULL DEFAULT 0 UNIQUE Check (length(data) > 8),
	[data] DATETIME DEFAULT (1 + 2),
	PRIMARY KEY (user_id, "data"));
CREATE INDEX `notes_idx0` ON `notes` ([user_id] ASC);
CREATE TABLE "a" (Title REAL PRIMARY KEY UNIQUE,
	`type` INT,
	UNIQUE ("Title", "type"),
	FOREIGN KEY ("Title", "type") REFERENCES [notes]
);
CREATE INDEX a_idx0 ON a (Title) WHERE "Title" IS NOT NULL;
CREATE UNIQUE INDEX `a_idx1` ON a (Title);
