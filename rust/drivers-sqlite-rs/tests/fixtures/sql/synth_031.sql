-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE "Ünï" (
  [Order] BLOB DEFAULT (datetime('now')), "length" TEXT NOT NULL, PRIMARY KEY (length, "Order"), UNIQUE (`length`, "Order"));
CREATE INDEX "Ünï_idx0" ON "Ünï" ("Order");
CREATE INDEX "Ünï_idx1" ON "Ünï" ("length");
CREATE TABLE `tags` ("ü" varchar (255) PRIMARY KEY
) WITHOUT ROWID;
CREATE TABLE items (
  amount double precision PRIMARY KEY DESC NOT NULL,
  [ü] INTEGER COLLATE NOCASE,
  [名前] INT NOT NULL UNIQUE,
  status DECIMAL(10, 2) NOT NULL REFERENCES tags,
  "código" BIGINT NOT NULL,
  "col-1" VARCHAR(10) NOT NULL CONSTRAINT ck CHECK	(amount BETWEEN 0 AND 10),
  UNIQUE ("amount", "名前"),
  CONSTRAINT fk2 FOREIGN KEY ("col-1", `status`) REFERENCES "Ünï" (length, "Order") ON UPDATE RESTRICT);
CREATE TABLE t2 ("Title" varchar (255) PRIMARY KEY CHECK  ([Order] > 0), check_col INTEGER DEFAULT X'00' UNIQUE, "key" double precision NOT NULL, x TEXT, "Order" TEXT UNIQUE, "type" double precision, y TEXT UNIQUE check -- c
  (`key` IN (1, 2, 3)) COLLATE NOCASE, UNIQUE ("Title", x), CONSTRAINT fk3 FOREIGN KEY ([type], "Order") REFERENCES items ("名前", "col-1") ON UPDATE SET DEFAULT MATCH SIMPLE
) WITHOUT ROWID;
CREATE INDEX t2_idx0 ON t2 (lower(Title), "Title") WHERE Title IS NOT NULL;
CREATE INDEX t2_idx1 ON t2 (lower(check_col), "check_col");
CREATE VIEW v_items0 AS SELECT [amount], status, "名前", "código" FROM `items`;
