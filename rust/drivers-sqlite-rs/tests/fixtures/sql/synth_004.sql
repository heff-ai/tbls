CREATE TABLE t1 ("código" NUMERIC PRIMARY KEY,
	post_id INT NOT NULL UNIQUE,
	created DATETIME,
	`e` INT GENERATED ALWAYS AS ("código" || '') VIRTUAL,
	"CHECK" BIGINT,
	id CHARACTER(20) NOT NULL,
	`x` DATETIME);
CREATE INDEX t1_idx0 ON t1 (e, created);
CREATE INDEX t1_idx1 ON t1 ("código" DESC, e) WHERE "código" IS NOT NULL;
CREATE INDEX `t1_idx2` ON t1 ("CHECK" ASC);
CREATE TABLE orders ("post_id" REAL) STRICT;
CREATE INDEX orders_idx0 ON orders (post_id COLLATE NOCASE);
CREATE INDEX orders_idx1 ON `orders` (post_id ASC);
CREATE INDEX `orders_idx2` ON orders (lower("post_id")) WHERE post_id IS NOT NULL;
CREATE TABLE [docs] (
  "value" DATETIME PRIMARY KEY DESC NOT NULL,
	status DECIMAL(10, 2) UNIQUE,
	"a b" varchar (255) UNIQUE,
	"Order" DECIMAL(10, 2) NOT NULL REFERENCES orders ("post_id"),
	created BLOB REFERENCES "orders" (`post_id`) ON DELETE RESTRICT,
	UNIQUE (created, `Order`),
	CONSTRAINT tck CHECK (`status` IN (1, 2, 3))
);
CREATE TABLE logs ("data" VARCHAR(10) PRIMARY KEY,
  "z9" BIGINT NOT NULL,
  value BIGINT REFERENCES t1 ("CHECK") ON DELETE RESTRICT,
  "idx",
  CHECK (data LIKE '%(%'),
  CONSTRAINT fk3 FOREIGN KEY (value) REFERENCES orders (`post_id`) ON UPDATE SET DEFAULT
);
CREATE INDEX logs_idx0 ON logs (z9 ASC) WHERE `z9` IS NOT NULL;
CREATE VIEW "v_docs0" AS  SELECT t."value" AS c0, u."código" AS c1 FROM "docs" AS t LEFT JOIN "t1" AS u ON 1 = 1;
CREATE VIEW v_docs1 AS -- c
  SELECT `Order` FROM `docs`;
CREATE VIEW "v_orders2" AS SELECT post_id FROM orders;
