-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE [b] (x PRIMARY KEY DESC NOT NULL UNIQUE,
  `status` CHARACTER(20) DEFAULT X'00',
  "ü" TEXT,
  updated BLOB NOT NULL,
  "y" CHARACTER(20) NOT NULL,
  [e] varchar (255) NOT NULL check (x LIKE '%(%'),
  user_id TEXT NOT NULL
);
CREATE INDEX b_idx0 ON b (user_id);
CREATE INDEX `b_idx1` ON b ("ü" COLLATE NOCASE, y);
CREATE INDEX "b_idx2" ON b (`status`) WHERE "status" IS NOT NULL;
CREATE TABLE logs ([e] DATETIME PRIMARY KEY,
	"名前" DATETIME NOT NULL DEFAULT 'it''s' REFERENCES b (y),
	"idx" VARCHAR(10) DEFAULT TRUE,
	"created",
	UNIQUE (e, "created"),
	CONSTRAINT tck CHECK ((("e" + 1) * 2) > 0),
	FOREIGN KEY ([名前]) REFERENCES b
);
CREATE INDEX logs_idx0 ON logs ("名前");
CREATE INDEX logs_idx1 ON logs ("名前");
CREATE INDEX logs_idx2 ON "logs" ("名前" DESC, "e");
CREATE TABLE t2 ("é" DECIMAL(10, 2) PRIMARY KEY NOT NULL check ("e" LIKE '%(%'),
	"名前" NUMERIC,
	updated varchar (255) NOT NULL DEFAULT X'00',
	"Order" NOT NULL,
	e INT GENERATED ALWAYS AS ("é" || '') VIRTUAL,
	"check_col" BOOLEAN,
	[body] VARCHAR(10) GENERATED ALWAYS AS ("é" || '') STORED,
	CHECK (length(e) > 9));
CREATE UNIQUE INDEX t2_idx0 ON t2 ("é" ASC, updated);
CREATE INDEX t2_idx1 ON t2 ("e", check_col);
CREATE TABLE a (
  "key" double precision PRIMARY KEY DESC,
	"Order" BIGINT DEFAULT '日本' UNIQUE,
	"idx" TEXT REFERENCES "logs" (`名前`),
	"e" TEXT,
	x INTEGER,
	`col-1` BIGINT,
	UNIQUE (x, "key"),
	CHECK (e IN (1, 2, 3)),
	CONSTRAINT fk3 FOREIGN KEY ("Order", "key") REFERENCES "b" (e, "status") ON UPDATE RESTRICT
);
CREATE TABLE "users" (e REAL DEFAULT 0 Check (e > 0));
CREATE INDEX "users_idx0" ON users ([e]);
CREATE INDEX users_idx1 ON users (e);
