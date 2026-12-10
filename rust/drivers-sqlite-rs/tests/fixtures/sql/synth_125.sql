-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE orders ([Order] DECIMAL(10, 2) PRIMARY KEY,
  "a b" DECIMAL(10, 2),
  `updated` BIGINT,
  value BIGINT
);
CREATE INDEX `orders_idx0` ON orders (lower(`Order`), `Order`);
CREATE INDEX "orders_idx1" ON orders ("a b" DESC);
CREATE TABLE "logs" (`id` BOOLEAN PRIMARY KEY CHECK /* c */ (id IN (1, 2, 3)),
  "key" INT,
  z9 DATETIME NOT NULL CHECK
  (id > 0) REFERENCES orders,
  "名前" CHARACTER(20) DEFAULT 1 UNIQUE COLLATE NOCASE,
  user_id CHARACTER(20) DEFAULT '日本' REFERENCES `orders` ("Order"),
  "status" DATETIME DEFAULT NULL);
CREATE UNIQUE INDEX `logs_idx0` ON logs (lower(`key`), "key");
CREATE INDEX `logs_idx1` ON [logs] (lower(status));
CREATE UNIQUE INDEX logs_idx2 ON logs (lower("名前"));
CREATE VIEW v_logs0 AS -- c
  SELECT "key" FROM logs;
CREATE VIEW v_orders1 AS -- c
  WITH w AS (SELECT "Order" AS k FROM orders) SELECT k FROM w;
CREATE TRIGGER trg_orders AFTER INSERT ON "orders" BEGIN SELECT 1; END;
