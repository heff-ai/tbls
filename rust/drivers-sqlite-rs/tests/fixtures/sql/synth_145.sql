CREATE TABLE b (
  z9 DATETIME,
	length CHARACTER(20) DEFAULT NULL,
	"x" INTEGER,
	"post_id" DEFAULT -1 COLLATE NOCASE,
	"código" BLOB check	(("z9" >= 0 AND "z9" < 100)),
	data REAL DEFAULT 1.5,
	PRIMARY KEY ("z9", x),
	UNIQUE (`x`, "post_id"));
CREATE INDEX b_idx0 ON b (z9, [x]) WHERE z9 IS NOT NULL;
CREATE INDEX `b_idx1` ON "b" (length);
CREATE INDEX [b_idx2] ON [b] (lower("post_id"));
CREATE TABLE t2 (
  "from" INT NOT NULL CONSTRAINT ck CHECK ("post_id" BETWEEN 0 AND 10),
  [updated] varchar (255) NOT NULL,
  [value] DECIMAL(10, 2) DEFAULT '<&>',
  post_id NUMERIC DEFAULT -1 CHECK (updated
    > 0),
  `type` varchar (255),
  PRIMARY KEY ("from", value)
);
CREATE INDEX "t2_idx0" ON "t2" (`value`);
CREATE UNIQUE INDEX "t2_idx1" ON t2 ([post_id] ASC);
CREATE TABLE "users" (
  body NUMERIC NOT NULL DEFAULT 0 UNIQUE,
  "key" BLOB UNIQUE CONSTRAINT ck CHECK -- c
  ((("key" + 1) * 2) > 0) REFERENCES "t2" ("type"),
  [Order] CHARACTER(20) DEFAULT '',
  amount VARCHAR(10) CHECK
  ("Order" LIKE '%(%'),
  "idx" CHARACTER(20) NOT NULL UNIQUE);
CREATE INDEX "users_idx0" ON users (amount COLLATE NOCASE);
CREATE INDEX [users_idx1] ON "users" ([body] COLLATE NOCASE) WHERE body IS NOT NULL;
CREATE UNIQUE INDEX `users_idx2` ON "users" (lower(amount));
CREATE TABLE `items` ("body" BLOB PRIMARY KEY NOT NULL UNIQUE, y varchar (255) NOT NULL check  ((("y" + 1) * 2) > 0), x DATETIME UNIQUE, UNIQUE (y, body)
);
CREATE INDEX "items_idx0" ON items ([y] COLLATE NOCASE);
CREATE INDEX items_idx1 ON `items` (x);
CREATE TABLE a (
  updated BLOB PRIMARY KEY NOT NULL, value INT DEFAULT CURRENT_TIMESTAMP CONSTRAINT ck CHECK	("Order" > 0), z9 BLOB DEFAULT '<&>', [length] DATETIME REFERENCES "b" ("z9") ON DELETE NO ACTION, `Order` INT
);
CREATE INDEX "a_idx0" ON a (updated ASC) WHERE updated IS NOT NULL;
