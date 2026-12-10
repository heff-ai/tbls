CREATE TABLE "ユーザー" (
  "ID" INTEGER PRIMARY KEY,
  "名前" TEXT NOT NULL DEFAULT '名無し' CHECK (length("名前") > 0),
  "emoji😀" TEXT,
  "e " TEXT DEFAULT ' ',
  "a<b>&c" TEXT DEFAULT '<&>'
);
CREATE TABLE "投稿" (
  id INTEGER PRIMARY KEY,
  "ユーザーID" INTEGER REFERENCES "ユーザー" ("ID")
);
CREATE INDEX "投稿_idx" ON "投稿" ("ユーザーID");
CREATE VIEW "ビュー" AS SELECT "名前" FROM "ユーザー" JOIN "投稿" ON "投稿"."ユーザーID" = "ユーザー"."ID";
CREATE TABLE "Ünïcödé" (ſ TEXT, "K" TEXT);
CREATE VIRTUAL TABLE "全文" USING fts5(本文);
CREATE VIEW kelvin AS SELECT 'uſing ftſ5' AS t;
CREATE VIEW kelvin2 AS SELECT 'USING fts5' AS t;
