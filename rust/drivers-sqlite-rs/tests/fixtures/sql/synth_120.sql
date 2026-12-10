CREATE TABLE "Ünï" (
  `post_id` TEXT PRIMARY KEY NOT NULL UNIQUE, "data" DECIMAL(10, 2), CONSTRAINT tck CHECK ("data" LIKE '%(%'));
CREATE INDEX "Ünï_idx0" ON "Ünï" (post_id);
CREATE INDEX "Ünï_idx1" ON "Ünï" ("post_id") WHERE `post_id` IS NOT NULL;
CREATE INDEX "Ünï_idx2" ON "Ünï" (lower("data"), data);
CREATE TABLE "テーブル" (
  "CHECK" double precision PRIMARY KEY COLLATE NOCASE REFERENCES "Ünï" ON DELETE NO ACTION, "Order" BLOB DEFAULT '' REFERENCES `Ünï` ("post_id"), CHECK (("CHECK" >= 0 AND "CHECK" < 100))
);
CREATE VIEW "v_テーブル0" AS  WITH w AS (SELECT "CHECK" AS k FROM "テーブル") SELECT k FROM w;
CREATE VIEW "v_テーブル1" AS  SELECT t.`CHECK` AS c0, u.[post_id] AS c1 FROM "テーブル" AS t /* c */ LEFT JOIN [Ünï] AS u ON 1 = 1;
CREATE VIEW "v_テーブル2" AS  SELECT "CHECK", "Order" FROM "テーブル";
