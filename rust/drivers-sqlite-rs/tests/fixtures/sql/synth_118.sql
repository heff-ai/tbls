-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE "Ünï" (
  "Order" NUMERIC DEFAULT NULL, [é] CHARACTER(20) DEFAULT '日本', e CHARACTER(20), "CHECK" INT CONSTRAINT ck CHECK (e IN (1, 2, 3)), "idx" NUMERIC DEFAULT (1 + 2) UNIQUE, value VARCHAR(10) UNIQUE, UNIQUE ("Order", "idx"), CHECK ("e" LIKE '%(%'));
CREATE VIEW [v_Ünï0] AS -- c
  SELECT "é", value, [Order], e FROM "Ünï";
CREATE VIEW "v_Ünï1" AS -- c
  SELECT [value] FROM "Ünï";
