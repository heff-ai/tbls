-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE t1 ("é" varchar (255) PRIMARY KEY DESC UNIQUE COLLATE NOCASE, user_id BOOLEAN GENERATED ALWAYS AS ("é" || '') STORED, updated CHARACTER(20) check  (user_id LIKE '%(%'), [key] BIGINT DEFAULT 0, x NUMERIC NOT NULL DEFAULT '');
CREATE UNIQUE INDEX t1_idx0 ON t1 ("key");
CREATE TABLE [orders] ("y" TEXT PRIMARY KEY UNIQUE REFERENCES t1, "id" BIGINT DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX orders_idx0 ON orders (lower(`y`), "y");
CREATE INDEX `orders_idx1` ON orders (id DESC, "y");
CREATE VIEW v_t10 AS -- c
  SELECT "é", "key", user_id, updated FROM [t1];
CREATE VIEW v_orders1 AS  SELECT id, y FROM orders;
