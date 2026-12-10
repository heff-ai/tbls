CREATE TABLE `users` (
  "col-1" REAL,
  name CHARACTER(20) DEFAULT '日本',
  [x] NUMERIC DEFAULT -1,
  "data",
  PRIMARY KEY (data, name),
  CHECK ("data"
    > 0));
CREATE INDEX users_idx0 ON `users` (x, "data");
CREATE UNIQUE INDEX users_idx1 ON "users" (x ASC);
CREATE TABLE "b" (
  Title TEXT UNIQUE REFERENCES users (data),
  CHECK (typeof([Title]) = 'text'));
CREATE TABLE "notes" (`check_col` TEXT PRIMARY KEY
);
CREATE TABLE "items" (
  "type" varchar (255) PRIMARY KEY DESC NOT NULL REFERENCES notes,
  "idx" INT
);
CREATE INDEX items_idx0 ON items ("idx" ASC, "type");
CREATE TABLE tags (
  [id] INT PRIMARY KEY NOT NULL REFERENCES [users] (x),
	updated ANY NOT NULL,
	"body" ANY DEFAULT '' UNIQUE,
	"idx" TEXT NOT NULL,
	"e" INT,
	CHECK (length(updated) > 0),
	FOREIGN KEY (id) REFERENCES items
) STRICT, WITHOUT ROWID;
CREATE TABLE snake_case_t (
  z9 CHARACTER(20) DEFAULT TRUE COLLATE NOCASE REFERENCES notes (check_col),
	"ü" TEXT UNIQUE,
	value CHARACTER(20) NOT NULL,
	PRIMARY KEY (value, z9),
	check (typeof([ü]) = 'text')
);
CREATE INDEX `snake_case_t_idx0` ON "snake_case_t" (z9 DESC);
CREATE VIEW "v_tags0" AS -- c
  SELECT "id" FROM [tags] UNION ALL SELECT "id" FROM tags;
CREATE VIEW "v_tags1" AS -- c
  SELECT "e" FROM [tags];
CREATE VIEW "v_users2" AS SELECT "col-1" FROM users UNION ALL SELECT "col-1" FROM users;
