-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE "orders" (
  data INTEGER DEFAULT '',
  length NUMERIC NOT NULL,
  [post_id] INT DEFAULT '<&>' UNIQUE,
  "type" INTEGER NOT NULL,
  "é" BOOLEAN,
  PRIMARY KEY (post_id, length),
  CONSTRAINT tck CHECK ("type" LIKE '%(%')) WITHOUT ROWID;
CREATE INDEX "orders_idx0" ON orders (lower([post_id]));
CREATE INDEX "orders_idx1" ON [orders] ("length" COLLATE NOCASE);
CREATE VIEW v_orders0 AS SELECT `data`, "é", post_id, "type", [length] FROM "orders";
CREATE TRIGGER trg_orders AFTER INSERT ON orders BEGIN SELECT 1; END;
