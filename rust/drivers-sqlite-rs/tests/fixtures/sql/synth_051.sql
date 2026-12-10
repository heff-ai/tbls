CREATE TABLE items ("from" REAL,
	data INTEGER NOT NULL,
	`a b` REAL NOT NULL DEFAULT 'it''s',
	PRIMARY KEY ("a b", data),
	UNIQUE ("data", "from"));
CREATE TABLE tags (`type` TEXT REFERENCES "items" ("data") ON DELETE RESTRICT);
CREATE UNIQUE INDEX tags_idx0 ON "tags" (lower("type"), "type");
CREATE TABLE [a] (post_id VARCHAR(10) PRIMARY KEY, Title varchar (255), UNIQUE (Title, "post_id")
);
CREATE UNIQUE INDEX a_idx0 ON `a` (post_id);
CREATE TABLE t2 (
  `key` INT NOT NULL UNIQUE, CONSTRAINT tck CHECK (length("key") > 2));
CREATE UNIQUE INDEX t2_idx0 ON t2 (`key`);
CREATE INDEX t2_idx1 ON t2 (lower("key"), "key");
CREATE TABLE CamelCase (
  e BIGINT);
CREATE UNIQUE INDEX `CamelCase_idx0` ON CamelCase (lower(e), "e");
CREATE INDEX CamelCase_idx1 ON CamelCase ([e]);
CREATE UNIQUE INDEX "CamelCase_idx2" ON CamelCase (e DESC) WHERE e IS NOT NULL;
CREATE TABLE snake_case_t ("ü" varchar (255) PRIMARY KEY Check ("body" IN (1, 2, 3)) COLLATE NOCASE,
  "user_id" TEXT DEFAULT '',
  check_col varchar (255) REFERENCES a ON DELETE NO ACTION,
  "idx" NOT NULL DEFAULT CURRENT_TIMESTAMP,
  body BOOLEAN,
  CONSTRAINT fk5 FOREIGN KEY (user_id) REFERENCES "t2" ("key")) WITHOUT ROWID;
CREATE VIEW "v_tags0" AS
  SELECT "type" FROM tags;
CREATE VIEW v_CamelCase1 AS
  WITH w AS (SELECT e AS k FROM CamelCase) SELECT k FROM w;
CREATE VIEW v_tags2 AS  SELECT "type" FROM tags UNION ALL SELECT "type" FROM "tags";
CREATE VIRTUAL TABLE fts_1 USING fts5(a, b);
