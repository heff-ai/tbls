CREATE TABLE logs ("amount" TEXT PRIMARY KEY, `from` REAL NOT NULL DEFAULT CURRENT_TIMESTAMP UNIQUE);
CREATE TABLE `orders` ([body] BOOLEAN NOT NULL DEFAULT 0 Check
  ("Order" != ''),
  "key" varchar (255),
  check_col CHARACTER(20),
  `from` REAL NOT NULL,
  [Order] BOOLEAN NOT NULL,
  `updated` DATETIME NOT NULL DEFAULT (datetime('now')) COLLATE NOCASE,
  e INTEGER REFERENCES [logs],
  UNIQUE ("Order", updated)
);
CREATE INDEX orders_idx0 ON orders (`key` DESC, "Order");
CREATE VIEW v_orders0 AS	WITH w AS (SELECT `body` AS k FROM `orders`) SELECT k FROM w;
CREATE VIEW v_logs1 AS -- c
  SELECT t.amount AS c0, u."body" AS c1 FROM logs AS t  LEFT JOIN orders AS u ON 1 = 1;
CREATE VIEW v_orders2 AS -- c
  SELECT "e", `from`, check_col FROM orders;
