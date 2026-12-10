CREATE TABLE [b] (
  "id" CHARACTER(20) PRIMARY KEY,
	"body" CHARACTER(20) CONSTRAINT ck CHECK /* c */ (y BETWEEN 0 AND 10),
	"key" GENERATED ALWAYS AS (id || '') STORED,
	"type" double precision DEFAULT '' check ("y" IN (1, 2, 3)),
	`é` DATETIME DEFAULT X'00' Check ("key" > 0),
	y DEFAULT (1 + 2),
	updated INTEGER DEFAULT '',
	UNIQUE ("key", "type"));
CREATE INDEX b_idx0 ON b ("key" DESC);
CREATE TABLE users ("idx" DATETIME PRIMARY KEY check	(`ü`
    > 0),
	"ü" DECIMAL(10, 2) NOT NULL CHECK /* c */ (((Title + 1) * 2) > 0),
	"from" REAL NOT NULL,
	data DECIMAL(10, 2) check ("from" IS NOT NULL),
	Title,
	CONSTRAINT tck CHECK ("from" IN (1, 2, 3)),
	CONSTRAINT fk1 FOREIGN KEY ("Title", "ü") REFERENCES b ("é", updated)
);
CREATE TABLE Comments (body NUMERIC NOT NULL REFERENCES users ("from"), [created] TEXT REFERENCES "users" (`data`), "id" DATETIME NOT NULL COLLATE NOCASE);
CREATE INDEX `Comments_idx0` ON Comments ("created" COLLATE NOCASE, "id");
CREATE TABLE orders (`a b` INTEGER DEFAULT NULL check  ((("a b" + 1) * 2) > 0) COLLATE NOCASE,
	name REAL NOT NULL UNIQUE,
	[col-1] INT,
	"e" VARCHAR(10),
	"body" NUMERIC,
	"Order" DATETIME,
	"from" REAL NOT NULL REFERENCES "users" (data));
CREATE INDEX orders_idx0 ON "orders" (lower("from"), [from]);
CREATE UNIQUE INDEX orders_idx1 ON orders ("e" ASC);
CREATE INDEX [orders_idx2] ON "orders" (lower([e]));
CREATE VIEW `v_b0` AS SELECT t."id" AS c0, u."idx" AS c1 FROM "b" AS t	LEFT JOIN users AS u ON 1 = 1;
CREATE TRIGGER trg_orders AFTER INSERT ON [orders] BEGIN SELECT 1; END;
CREATE VIRTUAL TABLE "fts_6" USING fts4(a, b);
