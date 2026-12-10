CREATE TABLE "テーブル" ("名前" varchar (255) PRIMARY KEY DESC check	("check_col" LIKE '%(%'),
  "check_col" DECIMAL(10, 2) NOT NULL DEFAULT X'00' COLLATE NOCASE,
  amount INT NOT NULL,
  "CHECK" INT UNIQUE,
  "é" double precision DEFAULT 1.5,
  UNIQUE (amount, "CHECK"),
  CONSTRAINT tck CHECK ("é"
    > 0)) WITHOUT ROWID;
CREATE INDEX "テーブル_idx0" ON `テーブル` (amount);
CREATE UNIQUE INDEX "テーブル_idx1" ON "テーブル" ("é" DESC, "名前");
CREATE UNIQUE INDEX `テーブル_idx2` ON "テーブル" (`amount`, "名前");
CREATE TABLE "CamelCase" ("type" REAL DEFAULT TRUE);
CREATE UNIQUE INDEX CamelCase_idx0 ON `CamelCase` ("type" COLLATE NOCASE);
CREATE INDEX CamelCase_idx1 ON CamelCase ("type") WHERE "type" IS NOT NULL;
CREATE INDEX `CamelCase_idx2` ON CamelCase ("type") WHERE "type" IS NOT NULL;
CREATE TABLE orders (e NUMERIC REFERENCES [テーブル] (amount),
  "CHECK" INT CONSTRAINT ck CHECK (updated > 0),
  "updated" DATETIME UNIQUE COLLATE NOCASE,
  "key" BLOB REFERENCES CamelCase ("type") ON DELETE NO ACTION,
  CONSTRAINT fk2 FOREIGN KEY (`key`) REFERENCES "CamelCase" ("type"));
CREATE INDEX `orders_idx0` ON "orders" (`CHECK`);
CREATE TABLE `t2` (
  "a b" REAL PRIMARY KEY UNIQUE REFERENCES CamelCase ("type"),
	"body" INT REFERENCES orders (`key`) ON DELETE CASCADE,
	`type` VARCHAR(10) Check (("type" >= 0 AND "type" < 100)),
	"user_id" INTEGER DEFAULT 1,
	"z9" NUMERIC NOT NULL DEFAULT NULL,
	UNIQUE ("type", "body"));
CREATE UNIQUE INDEX t2_idx0 ON t2 ([body]) WHERE body IS NOT NULL;
CREATE INDEX "t2_idx1" ON [t2] ("z9" ASC);
CREATE INDEX "t2_idx2" ON [t2] ("body" DESC, "a b");
CREATE VIEW "v_t20" AS
  SELECT "type", user_id, "a b", `z9` FROM "t2";
CREATE VIEW [v_CamelCase1] AS SELECT "type" FROM CamelCase;
CREATE VIEW `v_CamelCase2` AS /* c */ SELECT "type" FROM "CamelCase" UNION ALL SELECT [type] FROM `CamelCase`;
CREATE TRIGGER "trg_orders" AFTER INSERT ON "orders" BEGIN SELECT 1; END;
