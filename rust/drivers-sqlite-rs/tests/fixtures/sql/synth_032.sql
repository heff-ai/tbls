-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE t1 (
  "idx" INTEGER NOT NULL DEFAULT '<&>' UNIQUE COLLATE NOCASE, "e" NUMERIC CONSTRAINT ck CHECK /* c */ (x
    > 0), user_id DECIMAL(10, 2) DEFAULT 0, "x" REAL, "from" NOT NULL, "é" VARCHAR(10) DEFAULT -1, PRIMARY KEY ([x], "from")
);
CREATE UNIQUE INDEX `t1_idx0` ON t1 (lower(user_id));
CREATE TABLE `tags` ("ü" REAL,
  "name" BLOB,
  x REAL NOT NULL DEFAULT '' REFERENCES t1 ("from"),
  [key] INTEGER NOT NULL REFERENCES "t1" ("x"),
  "z9" INT NOT NULL Check (body
    > 0),
  body BLOB UNIQUE CHECK
  (name != ''),
  PRIMARY KEY ("x", body)
) STRICT;
CREATE INDEX "tags_idx0" ON tags (z9 DESC, `x`) WHERE z9 IS NOT NULL;
CREATE INDEX tags_idx1 ON tags (name COLLATE NOCASE);
CREATE TABLE "Ünï" ([updated] BLOB,
	"e" REAL NOT NULL,
	"name" NUMERIC NOT NULL DEFAULT -1 UNIQUE Check -- c
  (typeof("from") = 'text'),
	"é" BIGINT GENERATED ALWAYS AS (updated || ''),
	"from" BIGINT REFERENCES "t1" ("from") ON DELETE RESTRICT,
	PRIMARY KEY ("name", e),
	CHECK ("é"
    > 0),
	CONSTRAINT fk2 FOREIGN KEY (`e`, "name") REFERENCES "t1" (x, "é")
);
CREATE UNIQUE INDEX "Ünï_idx0" ON "Ünï" ("é" ASC);
CREATE TABLE "CamelCase" (
  created varchar (255) PRIMARY KEY,
	"é" CHARACTER(20) NOT NULL REFERENCES [t1] (`é`),
	`Title` double precision,
	[col-1] BIGINT,
	"código" BLOB NOT NULL
);
CREATE INDEX "CamelCase_idx0" ON "CamelCase" ("col-1" DESC);
CREATE UNIQUE INDEX "CamelCase_idx1" ON CamelCase (lower(created));
CREATE INDEX CamelCase_idx2 ON CamelCase (created DESC);
CREATE TABLE orders (
  y INT PRIMARY KEY NOT NULL UNIQUE);
CREATE INDEX orders_idx0 ON orders (lower(y));
CREATE TABLE [hyphen-t] ("idx" DATETIME NOT NULL check ("value" != ''), value DECIMAL(10, 2) Check -- c
  ("value" IN (1, 2, 3)), post_id VARCHAR(10), "e" NOT NULL DEFAULT 1.5, Title DEFAULT 0 REFERENCES "Ünï" ("from"), check ("Title"
    > 0), FOREIGN KEY ("Title", post_id) REFERENCES "Ünï");
CREATE VIEW "v_CamelCase0" AS SELECT "é", "col-1" FROM CamelCase;
