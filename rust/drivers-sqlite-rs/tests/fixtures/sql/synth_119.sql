CREATE TABLE t1 ("Order" BLOB PRIMARY KEY DESC NOT NULL check
  (typeof(`length`) = 'text'),
  "CHECK" INTEGER,
  length DECIMAL(10, 2) NOT NULL DEFAULT -1,
  e INT DEFAULT 1.5,
  CHECK (length
    > 0)
);
CREATE INDEX [t1_idx0] ON t1 (lower("CHECK"), "CHECK") WHERE "CHECK" IS NOT NULL;
CREATE TABLE "notes" (status REAL CONSTRAINT ck CHECK /* c */ (length("e") > 7), y INTEGER GENERATED ALWAYS AS (status || '') STORED, e DATETIME NOT NULL check (`y` != '') COLLATE NOCASE, PRIMARY KEY ([e], "status"));
CREATE INDEX [notes_idx0] ON "notes" (e DESC, [y]);
CREATE TABLE users (amount BOOLEAN NOT NULL,
  "type" BIGINT,
  data DATETIME DEFAULT 1.5 UNIQUE,
  created CONSTRAINT ck CHECK /* c */ ("amount" LIKE '%(%'),
  length DECIMAL(10, 2) DEFAULT 'x',
  "名前" TEXT NOT NULL DEFAULT NULL,
  "idx" double precision,
  PRIMARY KEY (length, amount),
  CONSTRAINT tck CHECK (created BETWEEN 0 AND 10));
CREATE INDEX users_idx0 ON [users] (lower([data]));
CREATE TABLE docs (
  "CHECK" CHARACTER(20) PRIMARY KEY Check ("CHECK"
    > 0)
);
CREATE INDEX "docs_idx0" ON docs (`CHECK`);
CREATE UNIQUE INDEX docs_idx1 ON `docs` ("CHECK" COLLATE NOCASE);
CREATE INDEX [docs_idx2] ON `docs` ("CHECK" ASC);
CREATE TABLE posts (
  `código` INT NOT NULL CONSTRAINT ck CHECK  ("é" BETWEEN 0 AND 10),
	"é" ANY DEFAULT 0 check /* c */ ([from] != '') REFERENCES notes (e) ON DELETE NO ACTION,
	[a b] TEXT,
	"from" REAL DEFAULT 0 CONSTRAINT ck CHECK -- c
  ("código" IN (1, 2, 3)),
	UNIQUE ("from", [código])) STRICT;
CREATE INDEX "posts_idx0" ON posts ("a b" ASC);
CREATE UNIQUE INDEX "posts_idx1" ON `posts` ("é" COLLATE NOCASE, "código") WHERE `é` IS NOT NULL;
CREATE INDEX posts_idx2 ON posts ([a b]);
