-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE [Ünï] ([x] INT,
	length BOOLEAN NOT NULL check /* c */ (x LIKE '%(%') COLLATE NOCASE,
	PRIMARY KEY (x, length)
);
CREATE TABLE a (check_col CHARACTER(20) PRIMARY KEY NOT NULL REFERENCES [Ünï] (length) ON DELETE NO ACTION,
  "col-1" INT NOT NULL,
  x BOOLEAN,
  "Title" double precision REFERENCES "Ünï" (length),
  "body" double precision COLLATE NOCASE,
  e BIGINT NOT NULL,
  UNIQUE (check_col, Title));
CREATE UNIQUE INDEX `a_idx0` ON `a` (lower(x));
CREATE INDEX "a_idx1" ON `a` (check_col) WHERE "check_col" IS NOT NULL;
CREATE TABLE docs (
  "key" DATETIME REFERENCES "Ünï" (`length`) ON DELETE SET NULL,
  "código" REAL UNIQUE REFERENCES "Ünï" (`x`),
  value VARCHAR(10) DEFAULT TRUE CONSTRAINT ck CHECK (("key" >= 0 AND "key" < 100)),
  CHECK ((("key" + 1) * 2) > 0),
  CONSTRAINT fk2 FOREIGN KEY (`value`, "key") REFERENCES `a` (body, [col-1])
);
CREATE UNIQUE INDEX [docs_idx0] ON `docs` ("key" DESC);
CREATE TABLE "b" (post_id varchar (255) PRIMARY KEY,
	"col-1" GENERATED ALWAYS AS (post_id || '') VIRTUAL,
	"updated",
	data BOOLEAN DEFAULT (1 + 2),
	"名前" double precision UNIQUE CHECK	(updated IN (1, 2, 3)),
	"ü" double precision NOT NULL UNIQUE,
	status NUMERIC NOT NULL CHECK ("post_id" != '') COLLATE NOCASE
);
CREATE INDEX b_idx0 ON [b] ("col-1" ASC);
CREATE INDEX b_idx1 ON b ([data]) WHERE `data` IS NOT NULL;
CREATE VIEW "v_a0" AS SELECT [check_col] FROM `a` UNION ALL SELECT "check_col" FROM a;
CREATE VIEW v_a1 AS  SELECT "col-1", x, "Title" FROM a;
CREATE VIRTUAL TABLE "fts_6" USING fts5(a, b);
