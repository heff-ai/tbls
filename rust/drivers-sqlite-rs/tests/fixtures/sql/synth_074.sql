CREATE TABLE "orders" (`e` INT NOT NULL DEFAULT '日本',
	"updated" BOOLEAN GENERATED ALWAYS AS (e || ''),
	length BIGINT Check ("length" BETWEEN 0 AND 10),
	UNIQUE (updated, "e")
);
CREATE INDEX "orders_idx0" ON `orders` (length ASC);
CREATE VIEW "v_orders0" AS SELECT updated FROM "orders";
CREATE VIEW "v_orders1" AS -- c
  SELECT "e" FROM [orders];
