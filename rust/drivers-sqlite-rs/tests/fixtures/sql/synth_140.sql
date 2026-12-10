CREATE TABLE tags (`col-1` varchar (255) PRIMARY KEY NOT NULL, "from" INTEGER CONSTRAINT ck CHECK	(length("col-1") > 9));
CREATE INDEX tags_idx0 ON "tags" ([col-1], "from");
CREATE TABLE t2 ("código" CHARACTER(20) NOT NULL REFERENCES [tags] ("from"),
	"amount" BOOLEAN DEFAULT TRUE UNIQUE,
	"a b" VARCHAR(10) NOT NULL,
	PRIMARY KEY ("código", "amount")
) WITHOUT ROWID;
CREATE INDEX "t2_idx0" ON "t2" (lower(`a b`)) WHERE "a b" IS NOT NULL;
CREATE INDEX [t2_idx1] ON [t2] (lower(`a b`), "a b");
CREATE INDEX t2_idx2 ON "t2" ("a b");
CREATE TABLE items (
  value ANY, "amount" TEXT NOT NULL DEFAULT (1 + 2), y INTEGER CONSTRAINT ck CHECK
  ([id] IN (1, 2, 3)) REFERENCES t2 ("a b"), e ANY, "id" TEXT REFERENCES `tags` ("from") ON DELETE SET DEFAULT) STRICT;
CREATE INDEX `items_idx0` ON items (lower("value")) WHERE "value" IS NOT NULL;
CREATE INDEX items_idx1 ON "items" (lower(y));
CREATE TABLE [t1] ("post_id" REAL DEFAULT NULL, "x" INT DEFAULT 0 UNIQUE CHECK -- c
  ((("a b" + 1) * 2) > 0), length BLOB DEFAULT 'x' REFERENCES tags ("col-1"), id VARCHAR(10) UNIQUE check ([id] != ''), "a b" BOOLEAN check /* c */ (post_id != ''), PRIMARY KEY ("a b", x));
CREATE UNIQUE INDEX `t1_idx0` ON [t1] ("a b") WHERE "a b" IS NOT NULL;
CREATE TABLE "CamelCase" (
  data varchar (255) DEFAULT 1.5,
	"a b" double precision,
	[type] NUMERIC,
	y REAL DEFAULT 'it''s' CHECK -- c
  ("name" != ''),
	name VARCHAR(10),
	"código" INTEGER CHECK	([a b]
    > 0),
	"amount" BOOLEAN,
	CONSTRAINT fk4 FOREIGN KEY (amount, `a b`) REFERENCES [items] ("y", id) ON UPDATE NO ACTION MATCH SIMPLE);
CREATE INDEX "CamelCase_idx0" ON CamelCase (amount) WHERE amount IS NOT NULL;
CREATE UNIQUE INDEX [CamelCase_idx1] ON "CamelCase" ("type" ASC, [y]) WHERE `type` IS NOT NULL;
CREATE TABLE "テーブル" (
  `from` varchar (255) PRIMARY KEY CONSTRAINT ck CHECK -- c
  ((x >= 0 AND x < 100)),
	"a b" NUMERIC,
	z9 INTEGER,
	`x` INTEGER DEFAULT X'00',
	value varchar (255),
	UNIQUE (value, "from"));
CREATE INDEX "テーブル_idx0" ON "テーブル" ("from" ASC, "a b");
CREATE INDEX "テーブル_idx1" ON "テーブル" (value COLLATE NOCASE);
CREATE VIEW "v_t10" AS -- c
  SELECT [x], `length` FROM "t1";
CREATE TRIGGER "trg_tags" AFTER INSERT ON tags BEGIN SELECT 1; END;
