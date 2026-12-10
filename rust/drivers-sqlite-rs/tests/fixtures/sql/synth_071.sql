-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "hyphen-t" (
  [created] TEXT PRIMARY KEY COLLATE NOCASE,
	"key" REAL,
	length GENERATED ALWAYS AS (created || '') STORED
);
CREATE TABLE orders (`updated` INTEGER PRIMARY KEY UNIQUE,
	"created" BLOB GENERATED ALWAYS AS ("updated" || '') STORED,
	CONSTRAINT tck CHECK (created LIKE '%(%')
);
CREATE INDEX orders_idx0 ON orders (updated, created);
CREATE TABLE `snake_case_t` (
  updated INTEGER NOT NULL Check
  ("a b" LIKE '%(%'),
  x BIGINT,
  "a b" NUMERIC,
  "ü" DECIMAL(10, 2) NOT NULL,
  "CHECK" BIGINT NOT NULL Check	("key" BETWEEN 0 AND 10) REFERENCES [hyphen-t] ([length]),
  "type" CHARACTER(20) NOT NULL CONSTRAINT ck CHECK	([key] LIKE '%(%'),
  "key" DECIMAL(10, 2) DEFAULT 'it''s',
  PRIMARY KEY ("CHECK", `x`),
  CONSTRAINT fk2 FOREIGN KEY ("a b", x) REFERENCES "hyphen-t" ("key", length));
CREATE TABLE "docs" (
  "Order" INT PRIMARY KEY, "é" TEXT DEFAULT CURRENT_TIMESTAMP UNIQUE, "from" INT NOT NULL DEFAULT 'it''s', CONSTRAINT fk3 FOREIGN KEY ("é", "from") REFERENCES snake_case_t ("key", x) ON UPDATE RESTRICT
) STRICT;
CREATE TABLE t2 ("ü" INTEGER PRIMARY KEY UNIQUE CHECK  ("value" IN (1, 2, 3)), "value" BIGINT NOT NULL Check
  (("value" >= 0 AND "value" < 100)));
CREATE INDEX t2_idx0 ON "t2" (lower("ü"), "ü") WHERE "ü" IS NOT NULL;
CREATE INDEX t2_idx1 ON t2 ("ü");
CREATE TABLE posts (
  amount BOOLEAN PRIMARY KEY NOT NULL,
  "CHECK" BLOB UNIQUE check  (e
    > 0),
  e TEXT DEFAULT CURRENT_TIMESTAMP CHECK (check_col > 0),
  check_col INTEGER,
  "created" INT,
  [length] VARCHAR(10),
  "ü" varchar (255) GENERATED ALWAYS AS (`amount` || ''),
  FOREIGN KEY (amount) REFERENCES `hyphen-t`
);
CREATE INDEX `posts_idx0` ON "posts" ([created]);
