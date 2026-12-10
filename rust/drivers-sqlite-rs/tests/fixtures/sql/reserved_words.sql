CREATE TABLE "select" ("from" TEXT, "where" INT, "check" TEXT CHECK ("check" != ''), "order" INT PRIMARY KEY);
CREATE TABLE "table" (id INTEGER PRIMARY KEY, "select_id" INT REFERENCES "select" ("order"));
CREATE INDEX "index" ON "table" ("select_id");
CREATE VIEW "view" AS SELECT "from" FROM "select" JOIN "table" ON "table"."select_id" = "select"."order";
