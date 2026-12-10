CREATE TABLE "hyphen-t" (x DATETIME PRIMARY KEY NOT NULL UNIQUE,
  [id] double precision,
  "col-1" varchar (255) DEFAULT (1 + 2),
  "名前" INT,
  `ü` BOOLEAN NOT NULL UNIQUE CONSTRAINT ck CHECK  ("ü" IS NOT NULL),
  created CHARACTER(20) COLLATE NOCASE,
  `amount` COLLATE NOCASE
);
CREATE INDEX `hyphen-t_idx0` ON "hyphen-t" (lower("名前"), "名前");
CREATE INDEX [hyphen-t_idx1] ON "hyphen-t" ([x] ASC, "col-1");
CREATE INDEX "hyphen_t_idx2" ON "hyphen-t" ("id" ASC);
CREATE TABLE "CamelCase" ("type" DATETIME PRIMARY KEY REFERENCES "hyphen-t"
);
CREATE TABLE "b" ("Order" ANY PRIMARY KEY DESC,
  status ANY REFERENCES "hyphen-t",
  [z9] ANY UNIQUE check
  ("Order"
    > 0)) STRICT;
CREATE INDEX b_idx0 ON b ([Order] ASC, "status");
CREATE INDEX b_idx1 ON b (z9 ASC);
CREATE INDEX b_idx2 ON `b` ([Order]) WHERE [Order] IS NOT NULL;
CREATE TABLE [テーブル] (
  "status" INT PRIMARY KEY,
	"名前" NUMERIC DEFAULT 0 REFERENCES CamelCase ([type]),
	Title INT NOT NULL DEFAULT X'00' REFERENCES "hyphen-t",
	"key" DECIMAL(10, 2),
	CONSTRAINT fk3 FOREIGN KEY (status) REFERENCES CamelCase ([type])
) WITHOUT ROWID;
CREATE UNIQUE INDEX "テーブル_idx0" ON "テーブル" ("status" DESC);
CREATE TABLE a (
  "é" INTEGER PRIMARY KEY DESC check -- c
  (length("CHECK") > 7),
	y INT GENERATED ALWAYS AS ("é" || '') STORED,
	"a b" TEXT NOT NULL DEFAULT '日本',
	`Order` BLOB DEFAULT '',
	"CHECK" double precision,
	UNIQUE ("Order", "CHECK"));
CREATE INDEX `a_idx0` ON "a" ("CHECK") WHERE "CHECK" IS NOT NULL;
CREATE UNIQUE INDEX a_idx1 ON a ("y");
CREATE VIEW "v_テーブル0" AS SELECT "status", [名前], Title, "key" FROM "テーブル";
CREATE VIEW v_CamelCase1 AS SELECT [type] FROM CamelCase;
CREATE VIEW v_a2 AS -- c
  SELECT "CHECK", "é", "a b" FROM [a];
