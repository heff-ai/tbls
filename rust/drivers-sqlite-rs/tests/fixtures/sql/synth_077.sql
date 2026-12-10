CREATE TABLE orders (
  "length" PRIMARY KEY COLLATE NOCASE,
  "type" BIGINT,
  UNIQUE ("type", `length`));
CREATE TABLE snake_case_t ("a b" INTEGER PRIMARY KEY DESC check  (id LIKE '%(%') REFERENCES `orders`, x BOOLEAN, id varchar (255) UNIQUE, FOREIGN KEY ("x") REFERENCES "orders");
CREATE INDEX [snake_case_t_idx0] ON "snake_case_t" (`a b`);
CREATE INDEX `snake_case_t_idx1` ON `snake_case_t` (lower("x"));
CREATE INDEX snake_case_t_idx2 ON snake_case_t (`a b`) WHERE "a b" IS NOT NULL;
CREATE TABLE posts ("from" varchar (255) PRIMARY KEY,
  "col-1" DECIMAL(10, 2) NOT NULL DEFAULT 1,
  CONSTRAINT tck CHECK ("col-1" LIKE '%(%'));
CREATE UNIQUE INDEX posts_idx0 ON posts ("from");
CREATE VIEW [v_posts0] AS -- c
  SELECT "from", "col-1" FROM "posts";
CREATE VIEW [v_orders1] AS	SELECT t.`length` AS c0, u."a b" AS c1 FROM `orders` AS t -- c
  LEFT JOIN [snake_case_t] AS u ON 1 = 1;
CREATE VIEW v_orders2 AS	SELECT length FROM orders;
