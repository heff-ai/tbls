CREATE TABLE "orders" (
  "idx" BLOB PRIMARY KEY,
	[Order] REAL,
	created NUMERIC NOT NULL DEFAULT -1,
	"z9" INTEGER DEFAULT CURRENT_TIMESTAMP COLLATE NOCASE,
	"user_id" BOOLEAN NOT NULL,
	name double precision);
CREATE INDEX [orders_idx0] ON orders (name DESC);
CREATE INDEX orders_idx1 ON "orders" (lower([user_id]));
CREATE TABLE snake_case_t (
  `col-1` DATETIME PRIMARY KEY NOT NULL CONSTRAINT ck CHECK -- c
  ((`col-1` >= 0 AND `col-1` < 100)) REFERENCES `orders` ("user_id")) WITHOUT ROWID;
CREATE INDEX snake_case_t_idx0 ON snake_case_t ("col-1" COLLATE NOCASE);
CREATE INDEX "snake_case_t_idx1" ON "snake_case_t" ("col-1") WHERE "col-1" IS NOT NULL;
CREATE INDEX snake_case_t_idx2 ON snake_case_t (`col-1`);
CREATE TABLE Comments (
  [length] VARCHAR(10) PRIMARY KEY DESC UNIQUE,
	z9 CHARACTER(20) check  (typeof(id) = 'text'),
	data REFERENCES snake_case_t ("col-1"),
	x BLOB CONSTRAINT ck CHECK  (("z9" >= 0 AND "z9" < 100)),
	"id" BIGINT NOT NULL,
	UNIQUE (x, z9)) WITHOUT ROWID;
CREATE UNIQUE INDEX `Comments_idx0` ON Comments (length);
CREATE TABLE logs (
  "check_col" TEXT PRIMARY KEY, "z9" VARCHAR(10) DEFAULT CURRENT_TIMESTAMP, "key" TEXT UNIQUE REFERENCES `snake_case_t` ([col-1]) ON DELETE SET NULL, id BLOB NOT NULL DEFAULT TRUE UNIQUE, name BOOLEAN DEFAULT X'00' check -- c
  (length("key") > 6) REFERENCES orders (user_id), "CHECK" double precision CONSTRAINT ck CHECK ("id" IS NOT NULL)
);
CREATE INDEX `logs_idx0` ON logs (id);
CREATE INDEX "logs_idx1" ON "logs" (lower("key"), "key");
CREATE VIEW v_snake_case_t0 AS
  SELECT "col-1" FROM snake_case_t UNION ALL SELECT "col-1" FROM "snake_case_t";
CREATE VIEW v_logs1 AS -- c
  SELECT "name", check_col, id, "CHECK", "key", z9 FROM [logs];
CREATE VIRTUAL TABLE `fts_9` USING fts5(a, b);
