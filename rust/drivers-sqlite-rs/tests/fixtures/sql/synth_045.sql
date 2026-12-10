-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE orders (data BLOB PRIMARY KEY DESC CHECK (data > 0),
	"código" NUMERIC DEFAULT X'00',
	"col-1" INTEGER DEFAULT 'x');
CREATE INDEX orders_idx0 ON [orders] (lower("col-1"), "col-1");
CREATE UNIQUE INDEX orders_idx1 ON `orders` (lower(`col-1`), `col-1`) WHERE "col-1" IS NOT NULL;
CREATE TABLE [logs] ("amount" REAL PRIMARY KEY UNIQUE CHECK (("é" >= 0 AND "é" < 100)),
	"a b" UNIQUE check ([y] BETWEEN 0 AND 10),
	"é" REAL REFERENCES [orders] (`col-1`),
	"y" INT UNIQUE Check	("amount" LIKE '%(%') REFERENCES orders
);
CREATE INDEX logs_idx0 ON logs (lower("a b"));
CREATE TABLE docs (id DECIMAL(10, 2) PRIMARY KEY DESC NOT NULL UNIQUE REFERENCES orders ("código"), "data" BLOB, "key" BLOB DEFAULT 0 CHECK /* c */ ((("col-1" + 1) * 2) > 0), y double precision CHECK	("key" LIKE '%(%') REFERENCES [orders] (data) ON DELETE SET DEFAULT, "col-1" VARCHAR(10) REFERENCES logs ("a b") ON DELETE NO ACTION, "ü" REAL DEFAULT 'it''s' REFERENCES "logs", UNIQUE (`ü`, "y"), check ("ü" > 0));
CREATE UNIQUE INDEX docs_idx0 ON docs (`col-1`, "key");
CREATE TABLE snake_case_t ("ü" REAL NOT NULL, Title BIGINT REFERENCES `docs` (data), body NUMERIC REFERENCES docs (id) ON DELETE SET DEFAULT, CONSTRAINT tck CHECK (Title
    > 0));
CREATE INDEX snake_case_t_idx0 ON snake_case_t ("Title");
CREATE TABLE CamelCase (
  "from" DECIMAL(10, 2) PRIMARY KEY CHECK /* c */ ("from" LIKE '%(%') COLLATE NOCASE,
	[Order] INTEGER NOT NULL
);
CREATE INDEX CamelCase_idx0 ON CamelCase ([Order] DESC);
CREATE VIEW [v_orders0] AS SELECT t.data AS c0, u.[amount] AS c1 FROM "orders" AS t
  LEFT JOIN logs AS u ON 1 = 1;
