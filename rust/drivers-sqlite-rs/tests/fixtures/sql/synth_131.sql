CREATE TABLE orders (check_col VARCHAR(10) PRIMARY KEY check  ("from" IN (1, 2, 3)),
	"a b" NUMERIC NOT NULL,
	value DECIMAL(10, 2) UNIQUE,
	created DEFAULT (datetime('now')),
	"x" NUMERIC NOT NULL,
	y INT,
	[from] DECIMAL(10, 2) DEFAULT X'00' CONSTRAINT ck CHECK ("a b" IS NOT NULL),
	UNIQUE (`x`, "a b")
);
CREATE UNIQUE INDEX orders_idx0 ON orders (lower("a b")) WHERE `a b` IS NOT NULL;
CREATE UNIQUE INDEX orders_idx1 ON orders ("from") WHERE [from] IS NOT NULL;
CREATE INDEX "orders_idx2" ON `orders` (lower(value));
CREATE VIEW v_orders0 AS SELECT `x`, `check_col`, "y" FROM `orders`;
CREATE VIRTUAL TABLE fts_3 USING fts5(a, b);
