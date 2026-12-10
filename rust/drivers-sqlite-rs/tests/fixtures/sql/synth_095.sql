CREATE TABLE "Ünï" (check_col DATETIME NOT NULL DEFAULT NULL,
	"名前" BOOLEAN NOT NULL,
	"ü" INTEGER UNIQUE,
	"código" TEXT NOT NULL DEFAULT (datetime('now')),
	y DATETIME,
	z9 INTEGER DEFAULT -1);
CREATE INDEX "Ünï_idx0" ON "Ünï" ("código" DESC);
CREATE TABLE notes (e BOOLEAN, status BOOLEAN NOT NULL, `type` INTEGER REFERENCES `Ünï` ("ü"), `from` double precision, name INTEGER, "amount" DECIMAL(10, 2) NOT NULL CHECK ("status" != ''), PRIMARY KEY (e, "from"), UNIQUE ([amount], [type])
);
CREATE TABLE "logs" (
  status VARCHAR(10) PRIMARY KEY NOT NULL, "é" BIGINT UNIQUE COLLATE NOCASE
);
CREATE TABLE docs (
  "body" BOOLEAN PRIMARY KEY DESC);
CREATE INDEX "docs_idx0" ON docs (lower(body), "body");
CREATE UNIQUE INDEX docs_idx1 ON docs ("body");
CREATE TABLE [items] (
  "ü" CHARACTER(20) NOT NULL DEFAULT 0 COLLATE NOCASE,
  "y" REAL REFERENCES "docs" (body),
  "código" DATETIME GENERATED ALWAYS AS ("ü" || '') STORED,
  [data] REAL COLLATE NOCASE REFERENCES "docs"
);
CREATE INDEX "items_idx0" ON items (`data` DESC);
CREATE INDEX items_idx1 ON items ("ü" ASC) WHERE "ü" IS NOT NULL;
CREATE VIEW v_items0 AS SELECT "ü" FROM items UNION ALL SELECT "ü" FROM "items";
CREATE VIEW v_docs1 AS -- c
  SELECT body FROM docs UNION ALL SELECT body FROM "docs";
CREATE VIEW v_logs2 AS /* c */ SELECT "é", status FROM logs;
