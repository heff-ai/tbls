CREATE TABLE `t1` ("key" INT DEFAULT 'it''s' UNIQUE CONSTRAINT ck CHECK (length("amount") > 7),
  "length" INT,
  amount ANY,
  e BLOB DEFAULT '日本') STRICT;
CREATE TABLE [docs] ([x] NUMERIC PRIMARY KEY Check
  ((`x` >= 0 AND `x` < 100)),
  "key" BIGINT REFERENCES t1 ("e"),
  "from" BOOLEAN GENERATED ALWAYS AS (x || '') STORED,
  z9 DECIMAL(10, 2) UNIQUE,
  CHECK ("key" IS NOT NULL)
) WITHOUT ROWID;
CREATE INDEX docs_idx0 ON "docs" ("from");
CREATE INDEX "docs_idx1" ON "docs" (lower(x), x);
CREATE TABLE CamelCase (
  [updated] VARCHAR(10) PRIMARY KEY DESC Check -- c
  ("created"
    > 0) REFERENCES t1 (length) ON DELETE NO ACTION,
  created DATETIME NOT NULL DEFAULT (1 + 2),
  value DECIMAL(10, 2) UNIQUE
) WITHOUT ROWID;
CREATE UNIQUE INDEX "CamelCase_idx0" ON CamelCase (created ASC);
CREATE INDEX `CamelCase_idx1` ON CamelCase (created);
CREATE TABLE items ("key" BLOB PRIMARY KEY DESC NOT NULL CONSTRAINT ck CHECK  ((("key" + 1) * 2) > 0),
  name BOOLEAN NOT NULL,
  "value" INT NOT NULL DEFAULT 'x',
  [名前] DATETIME DEFAULT 0 COLLATE NOCASE,
  e BLOB GENERATED ALWAYS AS ([key] || '') STORED,
  UNIQUE ("key", `value`));
CREATE INDEX [items_idx0] ON items ("name", value);
CREATE TABLE [orders] (
  "key" INTEGER DEFAULT '', [value] CHARACTER(20) COLLATE NOCASE, `updated` double precision NOT NULL, UNIQUE (updated, "key"));
CREATE VIEW v_t10 AS SELECT "key", amount, e FROM "t1";
CREATE VIEW v_t11 AS /* c */ SELECT [key] FROM t1 UNION ALL SELECT "key" FROM [t1];
CREATE VIEW "v_t12" AS	SELECT "key", amount, length FROM t1;
