CREATE TABLE "hyphen-t" (
  `Order` CHARACTER(20) PRIMARY KEY, "updated" NOT NULL
);
CREATE INDEX hyphen_t_idx0 ON `hyphen-t` (lower("Order"), "Order");
CREATE UNIQUE INDEX hyphen_t_idx1 ON "hyphen-t" ("Order" COLLATE NOCASE, updated) WHERE "Order" IS NOT NULL;
CREATE TABLE "テーブル" (
  "código" INTEGER NOT NULL, "ü" double precision NOT NULL, "type" VARCHAR(10), PRIMARY KEY ("código", "ü")) WITHOUT ROWID;
CREATE TABLE "users" (
  "col-1" INT NOT NULL,
  e BOOLEAN check  (typeof([e]) = 'text') COLLATE NOCASE,
  CONSTRAINT tck CHECK ("col-1" != ''));
CREATE UNIQUE INDEX "users_idx0" ON "users" (e) WHERE `e` IS NOT NULL;
CREATE INDEX users_idx1 ON users (e);
CREATE TABLE "Comments" (
  "col-1" CHARACTER(20) PRIMARY KEY NOT NULL,
  CHECK ("col-1" BETWEEN 0 AND 10));
CREATE VIEW v_users0 AS
  SELECT "col-1" FROM users UNION ALL SELECT "col-1" FROM users;
CREATE VIEW v_users1 AS	SELECT t.[col-1] AS c0, u."código" AS c1 FROM `users` AS t	LEFT JOIN "テーブル" AS u ON 1 = 1;
CREATE VIEW "v_hyphen-t2" AS /* c */ SELECT t."Order" AS c0, u.[col-1] AS c1 FROM "hyphen-t" AS t -- c
  LEFT JOIN Comments AS u ON 1 = 1;
