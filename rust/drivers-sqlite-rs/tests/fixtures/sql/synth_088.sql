CREATE TABLE "users" (
  "from" INTEGER UNIQUE, `id` BOOLEAN NOT NULL CONSTRAINT ck CHECK /* c */ (length("from") > 7), name VARCHAR(10) Check (("id" >= 0 AND "id" < 100)));
CREATE TABLE `Comments` (
  post_id REAL, name double precision NOT NULL, [x] DATETIME, "id" double precision NOT NULL REFERENCES `users` (name) ON DELETE NO ACTION, "ü" TEXT DEFAULT (1 + 2) Check	(`id` IS NOT NULL), length VARCHAR(10) NOT NULL Check ("created" IS NOT NULL), created INT, PRIMARY KEY (`post_id`, created), check (abs(created) < 5), CONSTRAINT fk1 FOREIGN KEY ("length", "ü") REFERENCES users (name, "from") ON UPDATE RESTRICT
);
CREATE TABLE orders (`body` INT PRIMARY KEY,
	data REAL NOT NULL COLLATE NOCASE,
	y INTEGER CONSTRAINT ck CHECK  (body IN (1, 2, 3)) REFERENCES Comments ([x]),
	name TEXT COLLATE NOCASE,
	`Order` BLOB DEFAULT TRUE CONSTRAINT ck CHECK ([body] IS NOT NULL) REFERENCES Comments (x) ON DELETE SET DEFAULT,
	UNIQUE ("Order", data)) STRICT;
CREATE INDEX `orders_idx0` ON "orders" (`body` ASC, `y`);
CREATE UNIQUE INDEX orders_idx1 ON "orders" (body);
CREATE TABLE logs ("amount" varchar (255) PRIMARY KEY,
	"from" DATETIME,
	`length` BLOB UNIQUE,
	"ü" CHARACTER(20) COLLATE NOCASE,
	UNIQUE (amount, "from"),
	FOREIGN KEY (amount) REFERENCES orders) WITHOUT ROWID;
CREATE UNIQUE INDEX logs_idx0 ON logs (lower("amount"), "amount");
CREATE VIEW v_users0 AS -- c
  SELECT t."from" AS c0, u."body" AS c1 FROM users AS t  LEFT JOIN "orders" AS u ON 1 = 1;
CREATE VIEW v_users1 AS  SELECT t.[from] AS c0, u.amount AS c1 FROM users AS t  LEFT JOIN logs AS u ON 1 = 1;
CREATE VIEW v_orders2 AS -- c
  SELECT t."body" AS c0, u."from" AS c1 FROM orders AS t LEFT JOIN users AS u ON 1 = 1;
CREATE VIRTUAL TABLE fts_3 USING fts4(a, b);
