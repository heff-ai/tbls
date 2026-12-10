-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE CamelCase (
  "col-1" VARCHAR(10) PRIMARY KEY CHECK
  (((`post_id` + 1) * 2) > 0),
  "CHECK" NUMERIC UNIQUE,
  "idx",
  post_id BLOB NOT NULL CHECK /* c */ ("id" != ''),
  [a b] VARCHAR(10),
  id varchar (255) GENERATED ALWAYS AS ("col-1" || '') VIRTUAL);
CREATE UNIQUE INDEX CamelCase_idx0 ON `CamelCase` (`col-1` COLLATE NOCASE);
CREATE TABLE posts (
  value REAL, created REAL GENERATED ALWAYS AS ([value] || '') STORED, `key` CHARACTER(20) NOT NULL UNIQUE CHECK  (name IS NOT NULL), e CHARACTER(20) REFERENCES [CamelCase] ("CHECK"), [name] REFERENCES "CamelCase" ("col-1"), CONSTRAINT fk1 FOREIGN KEY ("created", value) REFERENCES CamelCase ("a b", "col-1"));
CREATE INDEX "posts_idx0" ON `posts` (lower(value), `value`) WHERE "value" IS NOT NULL;
CREATE UNIQUE INDEX `posts_idx1` ON posts (`value` ASC);
CREATE TABLE notes (
  "check_col" DECIMAL(10, 2) PRIMARY KEY REFERENCES posts ([e]),
  "from" DEFAULT X'00' UNIQUE,
  "名前" DECIMAL(10, 2) NOT NULL,
  "idx" BLOB CONSTRAINT ck CHECK /* c */ ("idx" LIKE '%(%'),
  data INTEGER GENERATED ALWAYS AS (check_col || ''),
  UNIQUE (`名前`, "idx"),
  check ([idx] != ''),
  CONSTRAINT fk2 FOREIGN KEY (`名前`, `idx`) REFERENCES posts ("e", "created")
);
CREATE INDEX "notes_idx0" ON notes (lower(check_col));
CREATE INDEX notes_idx1 ON "notes" (`from` ASC);
CREATE INDEX "notes_idx2" ON "notes" ("idx", "名前") WHERE "idx" IS NOT NULL;
CREATE TABLE `logs` ("from" BOOLEAN,
  "z9" REAL DEFAULT (1 + 2),
  created INT,
  "idx" GENERATED ALWAYS AS ("from" || ''),
  "col-1" BLOB UNIQUE REFERENCES posts (created) ON DELETE SET NULL,
  UNIQUE (`from`, z9),
  CONSTRAINT tck CHECK (("from" >= 0 AND "from" < 100))
);
CREATE VIEW v_posts0 AS	SELECT `value` FROM "posts" UNION ALL SELECT "value" FROM [posts];
CREATE VIEW v_logs1 AS -- c
  SELECT t.`from` AS c0, u."value" AS c1 FROM logs AS t  LEFT JOIN [posts] AS u ON 1 = 1;
CREATE VIEW v_notes2 AS
  WITH w AS (SELECT "check_col" AS k FROM [notes]) SELECT k FROM w;
