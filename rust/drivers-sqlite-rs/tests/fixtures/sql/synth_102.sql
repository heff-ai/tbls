CREATE TABLE "テーブル" ("a b" INTEGER CHECK (`a b` IN (1, 2, 3)) COLLATE NOCASE, "código" varchar (255) NOT NULL CONSTRAINT ck CHECK ("código"
    > 0) COLLATE NOCASE, check_col BOOLEAN Check ((check_col >= 0 AND check_col < 100)), [amount] BOOLEAN
);
CREATE TABLE [Comments] ("type" DECIMAL(10, 2) PRIMARY KEY UNIQUE, check (length("type") > 4));
CREATE INDEX "Comments_idx0" ON "Comments" ("type" DESC) WHERE "type" IS NOT NULL;
CREATE INDEX Comments_idx1 ON "Comments" ("type" DESC) WHERE `type` IS NOT NULL;
CREATE TABLE "items" (
  created double precision PRIMARY KEY, check_col DECIMAL(10, 2) DEFAULT '日本' UNIQUE check (length("length") > 0), "idx" varchar (255) Check -- c
  ("body" > 0), "name" varchar (255) NOT NULL DEFAULT NULL, body DECIMAL(10, 2) DEFAULT 1.5, length INTEGER Check ((("idx" + 1) * 2) > 0) REFERENCES Comments, "key" BOOLEAN, FOREIGN KEY (length) REFERENCES Comments
);
CREATE TABLE `t1` (user_id BLOB,
	`a b` BLOB,
	PRIMARY KEY ("a b", user_id)
);
CREATE UNIQUE INDEX t1_idx0 ON t1 ("a b" COLLATE NOCASE, user_id);
CREATE TABLE `CamelCase` (
  `código` NOT NULL DEFAULT -1,
  "user_id" REAL DEFAULT (datetime('now')),
  "a b" BIGINT UNIQUE CHECK ("Order" != ''),
  body INTEGER NOT NULL,
  "Order",
  "type" CHARACTER(20) DEFAULT CURRENT_TIMESTAMP COLLATE NOCASE REFERENCES items (check_col));
CREATE UNIQUE INDEX "CamelCase_idx0" ON CamelCase ("código");
CREATE INDEX "CamelCase_idx1" ON "CamelCase" ("Order");
CREATE VIEW "v_Comments0" AS
  SELECT t."type" AS c0, u.created AS c1 FROM [Comments] AS t LEFT JOIN "items" AS u ON 1 = 1;
CREATE VIEW v_Comments1 AS	SELECT [type] FROM "Comments";
CREATE TRIGGER "trg_t1" AFTER INSERT ON t1 BEGIN SELECT 1; END;
