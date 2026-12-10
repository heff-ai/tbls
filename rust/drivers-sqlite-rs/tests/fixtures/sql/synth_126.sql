-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE docs (amount ANY PRIMARY KEY UNIQUE,
  `a b` INTEGER DEFAULT NULL UNIQUE,
  `y` ANY DEFAULT 1,
  "type" TEXT NOT NULL CHECK  (y IN (1, 2, 3))) STRICT;
CREATE INDEX docs_idx0 ON "docs" (amount);
CREATE INDEX docs_idx1 ON docs (y ASC, "a b");
CREATE TABLE [t1] ("type" varchar (255) PRIMARY KEY REFERENCES docs ("a b") ON DELETE NO ACTION,
	post_id DECIMAL(10, 2) NOT NULL REFERENCES "docs" ([y]) ON DELETE SET NULL) WITHOUT ROWID;
CREATE INDEX [t1_idx0] ON "t1" (post_id);
CREATE TABLE "orders" (
  x PRIMARY KEY DESC,
  "idx" varchar (255) GENERATED ALWAYS AS (x || '') VIRTUAL,
  "Order" CHARACTER(20) DEFAULT CURRENT_TIMESTAMP check (x IN (1, 2, 3)),
  CHECK ((("x" + 1) * 2) > 0));
CREATE INDEX orders_idx0 ON "orders" (lower("idx"), "idx");
CREATE UNIQUE INDEX orders_idx1 ON "orders" ("Order", "idx");
CREATE TABLE `t2` ("idx" INTEGER check ("from" != ''),
	"名前" INTEGER NOT NULL,
	"col-1" DECIMAL(10, 2) CHECK ((("idx" + 1) * 2) > 0) REFERENCES "docs" ("a b") ON DELETE NO ACTION,
	"from" double precision Check	("名前" > 0),
	UNIQUE ("from", "col-1"));
CREATE UNIQUE INDEX t2_idx0 ON `t2` ([from] ASC) WHERE "from" IS NOT NULL;
CREATE INDEX t2_idx1 ON "t2" ("from" DESC);
CREATE INDEX t2_idx2 ON "t2" ("名前");
CREATE TABLE users (
  "名前" DECIMAL(10, 2) PRIMARY KEY CONSTRAINT ck CHECK	((`data` >= 0 AND `data` < 100)) REFERENCES docs (y),
	updated NUMERIC REFERENCES [orders] (x) ON DELETE CASCADE,
	body VARCHAR(10),
	data varchar (255) NOT NULL DEFAULT '<&>' CONSTRAINT ck CHECK  (length(data) > 0),
	[length] NUMERIC DEFAULT X'00' UNIQUE Check ((updated >= 0 AND updated < 100)),
	"código" VARCHAR(10) NOT NULL DEFAULT '<&>');
CREATE INDEX users_idx0 ON users ("length") WHERE length IS NOT NULL;
CREATE INDEX `users_idx1` ON users (body DESC, [名前]);
CREATE INDEX users_idx2 ON users (data DESC, "código");
CREATE VIEW v_orders0 AS /* c */ SELECT "Order", "x" FROM `orders`;
