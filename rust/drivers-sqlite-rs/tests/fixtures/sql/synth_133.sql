CREATE TABLE `テーブル` (
  "col-1" INTEGER, "id" double precision NOT NULL DEFAULT 1.5, "código" DATETIME DEFAULT -1);
CREATE INDEX "テーブル_idx0" ON [テーブル] ([col-1] COLLATE NOCASE);
CREATE INDEX "テーブル_idx1" ON "テーブル" (id);
CREATE TABLE [orders] (
  Title TEXT PRIMARY KEY,
  "col-1" VARCHAR(10) REFERENCES "テーブル" ("código"),
  "é" CHARACTER(20) NOT NULL,
  check_col REAL NOT NULL UNIQUE,
  created INTEGER NOT NULL,
  `key` DECIMAL(10, 2),
  "body" BIGINT,
  CONSTRAINT fk1 FOREIGN KEY (`created`, "key") REFERENCES "テーブル" (`código`, id));
CREATE INDEX "orders_idx0" ON "orders" (`body`);
CREATE UNIQUE INDEX `orders_idx1` ON [orders] ("created" DESC, Title);
CREATE TABLE a (
  Title BIGINT PRIMARY KEY,
  "body" CHARACTER(20),
  "check_col" REAL,
  "idx" INT DEFAULT TRUE UNIQUE);
CREATE INDEX a_idx0 ON a ([body] DESC);
CREATE INDEX a_idx1 ON a (`idx` COLLATE NOCASE);
CREATE TABLE docs ("col-1" DATETIME NOT NULL,
  z9 DECIMAL(10, 2) NOT NULL,
  body BOOLEAN NOT NULL REFERENCES "テーブル" (id) ON DELETE RESTRICT,
  "status" CHARACTER(20) DEFAULT NULL UNIQUE COLLATE NOCASE,
  `data` VARCHAR(10) COLLATE NOCASE,
  user_id DATETIME NOT NULL DEFAULT 1.5,
  `e` DECIMAL(10, 2) NOT NULL,
  PRIMARY KEY (user_id, `status`));
CREATE VIEW "v_orders0" AS SELECT body, check_col, "key" FROM orders;
CREATE TRIGGER "trg_docs" AFTER INSERT ON "docs" BEGIN SELECT 1; END;
