-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE "hyphen-t" ("名前" TEXT PRIMARY KEY,
  created INTEGER NOT NULL,
  [Title] INT DEFAULT CURRENT_TIMESTAMP COLLATE NOCASE,
  "código" TEXT,
  "idx" INTEGER,
  `e` INTEGER,
  "status" BLOB NOT NULL DEFAULT 'it''s'
) STRICT;
CREATE UNIQUE INDEX [hyphen-t_idx0] ON [hyphen-t] (status);
CREATE INDEX hyphen_t_idx1 ON "hyphen-t" (status COLLATE NOCASE) WHERE `status` IS NOT NULL;
CREATE INDEX "hyphen-t_idx2" ON "hyphen-t" (lower(e));
CREATE TABLE `posts` (
  "名前" BIGINT PRIMARY KEY CONSTRAINT ck CHECK ("type" IS NOT NULL),
	[x] NUMERIC NOT NULL,
	"type" TEXT Check /* c */ (updated
    > 0) REFERENCES [hyphen-t],
	"updated" BIGINT,
	"Order" DEFAULT 'x',
	[ü] VARCHAR(10) NOT NULL DEFAULT TRUE UNIQUE,
	[z9] VARCHAR(10) NOT NULL CONSTRAINT ck CHECK (z9
    > 0)
);
CREATE INDEX "posts_idx0" ON "posts" (z9 COLLATE NOCASE);
CREATE INDEX posts_idx1 ON "posts" ("名前" DESC) WHERE `名前` IS NOT NULL;
CREATE INDEX `posts_idx2` ON posts ("type");
CREATE TABLE "b" ("a b" DECIMAL(10, 2) PRIMARY KEY COLLATE NOCASE, body REAL NOT NULL Check	(("idx" >= 0 AND "idx" < 100)), `idx` REAL);
CREATE INDEX b_idx0 ON b ([body] DESC, "a b");
CREATE INDEX `b_idx1` ON b (lower("idx"), "idx");
CREATE INDEX "b_idx2" ON "b" (body) WHERE "body" IS NOT NULL;
CREATE TABLE `Ünï` (`updated` BOOLEAN PRIMARY KEY NOT NULL, [key] TEXT GENERATED ALWAYS AS (updated || ''), data INT UNIQUE check ("updated" IS NOT NULL), amount VARCHAR(10) DEFAULT '日本', `user_id` BLOB GENERATED ALWAYS AS (updated || ''), [a b] REAL DEFAULT 'it''s' UNIQUE, "名前" varchar (255), CHECK ((("key" + 1) * 2) > 0)
);
CREATE INDEX "Ünï_idx0" ON [Ünï] ("key" ASC);
CREATE UNIQUE INDEX "Ünï_idx1" ON "Ünï" (user_id DESC, amount);
CREATE INDEX "Ünï_idx2" ON [Ünï] ("a b");
CREATE TABLE t2 (
  "Order" DECIMAL(10, 2) PRIMARY KEY DESC NOT NULL check (typeof(z9) = 'text'),
  "a b" INTEGER COLLATE NOCASE,
  "body" TEXT UNIQUE,
  z9 varchar (255),
  UNIQUE ("body", "a b")
) WITHOUT ROWID;
CREATE INDEX t2_idx0 ON "t2" ("a b" COLLATE NOCASE);
CREATE INDEX t2_idx1 ON t2 ("a b");
CREATE INDEX t2_idx2 ON [t2] ("z9");
CREATE VIRTUAL TABLE fts_2 USING fts5(a, b);
