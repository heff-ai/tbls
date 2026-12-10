CREATE TABLE logs (`col-1` REAL NOT NULL Check ("col-1" LIKE '%(%'));
CREATE INDEX logs_idx0 ON "logs" (lower("col-1"));
CREATE UNIQUE INDEX logs_idx1 ON "logs" ("col-1");
CREATE TABLE t1 (
  data BLOB PRIMARY KEY DESC CONSTRAINT ck CHECK	(("data" >= 0 AND "data" < 100)) REFERENCES "logs" ("col-1"), [value] ANY Check ([type] BETWEEN 0 AND 10) COLLATE NOCASE, "length" REAL NOT NULL DEFAULT 1.5, user_id REAL check ("type" LIKE '%(%'), "type" INT NOT NULL DEFAULT '<&>' UNIQUE, CONSTRAINT fk1 FOREIGN KEY (`type`) REFERENCES logs ("col-1") MATCH SIMPLE) STRICT;
CREATE INDEX t1_idx0 ON "t1" ("type" DESC, "user_id") WHERE [type] IS NOT NULL;
CREATE TABLE snake_case_t (
  "name" varchar (255) NOT NULL REFERENCES "t1" (user_id), "名前" BIGINT NOT NULL, "from" NUMERIC DEFAULT -1 REFERENCES t1 (`type`) ON DELETE SET DEFAULT, status DECIMAL(10, 2) NOT NULL, UNIQUE ("名前", status));
CREATE INDEX [snake_case_t_idx0] ON [snake_case_t] (status DESC) WHERE status IS NOT NULL;
CREATE TABLE "items" (
  `key` DECIMAL(10, 2) CONSTRAINT ck CHECK ("key" IN (1, 2, 3)),
	amount NUMERIC NOT NULL DEFAULT (1 + 2),
	PRIMARY KEY ("amount", [key]),
	CHECK ((("key" + 1) * 2) > 0));
CREATE UNIQUE INDEX items_idx0 ON items ("key" COLLATE NOCASE, [amount]) WHERE "key" IS NOT NULL;
CREATE INDEX "items_idx1" ON items (amount);
CREATE VIEW v_logs0 AS	SELECT t.[col-1] AS c0, u."key" AS c1 FROM "logs" AS t LEFT JOIN items AS u ON 1 = 1;
