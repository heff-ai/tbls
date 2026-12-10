-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE users (
  [y] BOOLEAN UNIQUE Check	(abs("id") < 5),
	`created` BLOB UNIQUE,
	[a b] varchar (255),
	[código] double precision NOT NULL UNIQUE,
	id DATETIME GENERATED ALWAYS AS ("y" || '') VIRTUAL,
	UNIQUE ("a b", created)
);
CREATE INDEX "users_idx0" ON `users` ("código") WHERE "código" IS NOT NULL;
CREATE INDEX users_idx1 ON "users" (id COLLATE NOCASE);
CREATE TABLE [posts] (
  x VARCHAR(10) PRIMARY KEY,
  e BOOLEAN NOT NULL DEFAULT (datetime('now')) UNIQUE,
  check ((([e] + 1) * 2) > 0)
);
CREATE INDEX posts_idx0 ON posts ("x");
CREATE INDEX posts_idx1 ON posts (`x` COLLATE NOCASE);
CREATE TABLE "t1" ("col-1" TEXT REFERENCES posts (x),
	amount REAL,
	updated ANY NOT NULL DEFAULT X'00' UNIQUE CONSTRAINT ck CHECK /* c */ ((("key" + 1) * 2) > 0),
	"Order" INTEGER COLLATE NOCASE,
	"type" REAL NOT NULL CONSTRAINT ck CHECK
  ("Order" BETWEEN 0 AND 10),
	"post_id" ANY check
  ("type" IS NOT NULL),
	"key" INT,
	PRIMARY KEY ("type", amount),
	CONSTRAINT tck CHECK ("key" IN (1, 2, 3))) STRICT, WITHOUT ROWID;
CREATE INDEX t1_idx0 ON [t1] ("col-1");
CREATE TABLE "tags" (
  updated DATETIME PRIMARY KEY UNIQUE,
	amount INTEGER UNIQUE,
	"col-1" INT NOT NULL UNIQUE,
	[z9] varchar (255),
	`key` varchar (255) DEFAULT 0 check ("col-1" != '') REFERENCES posts ON DELETE RESTRICT);
CREATE TABLE `t2` (`status` DATETIME NOT NULL,
  "col-1" INT NOT NULL DEFAULT 'x',
  `a b` double precision REFERENCES "t1" ("Order") ON DELETE SET DEFAULT,
  "name" varchar (255) NOT NULL,
  "é" INTEGER NOT NULL);
CREATE INDEX "t2_idx0" ON t2 ("a b");
CREATE INDEX t2_idx1 ON `t2` (lower("col-1"), "col-1") WHERE `col-1` IS NOT NULL;
CREATE INDEX "t2_idx2" ON "t2" ("é" COLLATE NOCASE, "name") WHERE "é" IS NOT NULL;
CREATE VIEW v_users0 AS
  SELECT [id], [código], "y" FROM [users];
