CREATE TABLE "CamelCase" (
  "é" NUMERIC,
	"key" varchar (255) DEFAULT -1 COLLATE NOCASE,
	"from" INTEGER NOT NULL COLLATE NOCASE,
	PRIMARY KEY ("key", "é")
);
CREATE TABLE `t1` (y REAL,
	"updated" REAL NOT NULL CHECK ("updated" IN (1, 2, 3)),
	name varchar (255) DEFAULT '<&>',
	"length" DECIMAL(10, 2) NOT NULL,
	z9 CHARACTER(20) NOT NULL REFERENCES CamelCase ("from") ON DELETE CASCADE);
CREATE TABLE items (
  x BIGINT PRIMARY KEY NOT NULL check
  ("código" != ''),
  "código" TEXT DEFAULT X'00' CHECK (`Title` != ''),
  "Title" varchar (255) DEFAULT -1,
  amount double precision DEFAULT TRUE,
  UNIQUE (amount, "Title")
);
CREATE VIEW `v_items0` AS SELECT x FROM `items` UNION ALL SELECT x FROM [items];
CREATE VIEW "v_CamelCase1" AS  SELECT [é] FROM "CamelCase" UNION ALL SELECT [é] FROM CamelCase;
CREATE VIEW v_t12 AS /* c */ SELECT `z9`, "y", length FROM t1;
