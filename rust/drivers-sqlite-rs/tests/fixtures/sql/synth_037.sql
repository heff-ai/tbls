CREATE TABLE "t1" (
  body DATETIME PRIMARY KEY,
  "é" DATETIME UNIQUE,
  "amount" BLOB NOT NULL,
  id REAL DEFAULT 1 UNIQUE,
  name DECIMAL(10, 2) DEFAULT '日本' CONSTRAINT ck CHECK -- c
  ("é" != ''),
  UNIQUE ("id", "amount"));
CREATE TABLE "t2" (
  `updated` NUMERIC PRIMARY KEY CHECK ((status >= 0 AND status < 100)) REFERENCES t1, user_id INT NOT NULL UNIQUE REFERENCES [t1], "é" VARCHAR(10) CONSTRAINT ck CHECK	("user_id" LIKE '%(%'), status BIGINT NOT NULL DEFAULT 1 UNIQUE, "from" DECIMAL(10, 2), "id" DECIMAL(10, 2) UNIQUE CONSTRAINT ck CHECK
  (`from` IS NOT NULL) REFERENCES "t1" ("name") ON DELETE CASCADE
);
CREATE INDEX [t2_idx0] ON t2 (updated COLLATE NOCASE);
CREATE UNIQUE INDEX t2_idx1 ON [t2] (id DESC, "user_id");
CREATE TABLE notes ("check_col" BLOB PRIMARY KEY DESC, [id] varchar (255) DEFAULT '日本' check (check_col != '') REFERENCES "t2" ON DELETE RESTRICT, y NUMERIC NOT NULL DEFAULT -1 CHECK
  (length("check_col") > 8), "x" DEFAULT -1 CHECK ("check_col" IN (1, 2, 3)) REFERENCES t1 (id), amount VARCHAR(10) Check (length(y) > 9), "name" NUMERIC, z9 NUMERIC, UNIQUE ("z9", y), FOREIGN KEY (`id`) REFERENCES "t2");
CREATE INDEX "notes_idx0" ON notes (x DESC, check_col);
CREATE TABLE posts (
  body DECIMAL(10, 2) DEFAULT '日本' COLLATE NOCASE,
  "ü" VARCHAR(10) REFERENCES notes,
  name REAL UNIQUE REFERENCES "t2" ("é") ON DELETE SET NULL);
CREATE TABLE "users" (e DECIMAL(10, 2) NOT NULL);
CREATE UNIQUE INDEX "users_idx0" ON users (`e` DESC);
CREATE INDEX [users_idx1] ON users (e COLLATE NOCASE) WHERE `e` IS NOT NULL;
CREATE TABLE [items] (
  [y] INTEGER PRIMARY KEY UNIQUE,
	"a b" INT NOT NULL DEFAULT 1.5 CONSTRAINT ck CHECK ((("y" + 1) * 2) > 0),
	[name],
	CONSTRAINT fk5 FOREIGN KEY ("a b", name) REFERENCES `notes` (x, name)) WITHOUT ROWID;
CREATE INDEX items_idx0 ON "items" (`a b`);
CREATE UNIQUE INDEX "items_idx1" ON `items` ("y" ASC, "a b");
CREATE VIRTUAL TABLE fts_1 USING FTS5(a, b);
