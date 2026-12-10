CREATE TABLE logs (
  [z9] VARCHAR(10) PRIMARY KEY) WITHOUT ROWID;
CREATE INDEX `logs_idx0` ON logs (lower([z9]));
CREATE INDEX logs_idx1 ON [logs] (z9);
CREATE TABLE orders (
  `idx` BOOLEAN COLLATE NOCASE, "Order" double precision COLLATE NOCASE REFERENCES logs (z9), "name" BLOB GENERATED ALWAYS AS ("idx" || '') VIRTUAL, created DATETIME DEFAULT NULL, id DATETIME GENERATED ALWAYS AS ("idx" || '') STORED, PRIMARY KEY ("idx", created), UNIQUE ([idx], [name]), CONSTRAINT fk1 FOREIGN KEY (`idx`) REFERENCES "logs" (z9));
CREATE UNIQUE INDEX "orders_idx0" ON orders (id ASC);
CREATE TABLE "t2" (
  body CHARACTER(20),
	id CHARACTER(20),
	"é" CHARACTER(20),
	"from" TEXT,
	`post_id` BIGINT NOT NULL UNIQUE,
	"z9" INTEGER UNIQUE REFERENCES orders (created),
	PRIMARY KEY (post_id, [é]),
	check ((body >= 0 AND body < 100))
);
CREATE INDEX t2_idx0 ON "t2" ("id" DESC, "from") WHERE id IS NOT NULL;
CREATE INDEX t2_idx1 ON t2 (body COLLATE NOCASE);
CREATE VIEW v_orders0 AS /* c */ WITH w AS (SELECT [idx] AS k FROM orders) SELECT k FROM w;
CREATE VIEW v_t21 AS /* c */ SELECT "from", post_id, id, "é", "body" FROM t2;
CREATE VIEW "v_orders2" AS SELECT "id", "Order", "idx", "name" FROM "orders";
