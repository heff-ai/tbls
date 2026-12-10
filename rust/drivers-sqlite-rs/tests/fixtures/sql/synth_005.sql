CREATE TABLE "b" ("key" varchar (255) PRIMARY KEY NOT NULL UNIQUE CHECK  (`x` LIKE '%(%'),
  [x] DECIMAL(10, 2) NOT NULL,
  "Order" double precision DEFAULT NULL check (value > 0),
  value DATETIME DEFAULT 1.5,
  `check_col` BIGINT,
  [a b] REAL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE ("Order", "value")
);
CREATE INDEX b_idx0 ON [b] ("Order");
CREATE INDEX "b_idx1" ON b (x COLLATE NOCASE);
CREATE TABLE `CamelCase` (
  [body] INTEGER PRIMARY KEY,
  "key" DATETIME DEFAULT '' UNIQUE REFERENCES b ("value"),
  "Order" BOOLEAN NOT NULL CHECK /* c */ (`body` IN (1, 2, 3)),
  check_col BOOLEAN check  ("check_col" > 0));
CREATE TABLE `Ünï` (
  [post_id] double precision,
  "col-1" REAL NOT NULL UNIQUE REFERENCES CamelCase ([Order]) ON DELETE SET NULL,
  "amount" REAL UNIQUE,
  [data] CHARACTER(20) REFERENCES CamelCase ("check_col"),
  `check_col` BIGINT GENERATED ALWAYS AS (post_id || '') STORED,
  CHECK ("col-1" IN (1, 2, 3)));
CREATE TABLE Comments (e PRIMARY KEY DESC, "a b" REAL, "post_id" NUMERIC UNIQUE, "key" NUMERIC, "from" CHARACTER(20));
CREATE TABLE users (
  "key" CHARACTER(20) PRIMARY KEY, [user_id] BLOB DEFAULT -1 check -- c
  ("key" > 0));
CREATE UNIQUE INDEX users_idx0 ON users (lower(`user_id`), [user_id]);
CREATE INDEX "users_idx1" ON [users] ("key") WHERE `key` IS NOT NULL;
CREATE TABLE `tags` ("a b" NUMERIC PRIMARY KEY UNIQUE,
	x INT GENERATED ALWAYS AS ("a b" || '') STORED,
	"código" BOOLEAN DEFAULT TRUE) WITHOUT ROWID;
CREATE INDEX tags_idx0 ON "tags" (lower(x));
CREATE VIEW `v_b0` AS
  WITH w AS (SELECT "key" AS k FROM b) SELECT k FROM w;
CREATE VIEW `v_tags1` AS /* c */ WITH w AS (SELECT `a b` AS k FROM tags) SELECT k FROM w;
CREATE TRIGGER [trg_users] AFTER INSERT ON users BEGIN SELECT 1; END;
