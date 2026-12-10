CREATE TABLE snake_case_t (
  "名前" DATETIME PRIMARY KEY DESC NOT NULL, CHECK ("名前" IS NOT NULL));
CREATE INDEX snake_case_t_idx0 ON "snake_case_t" ("名前" COLLATE NOCASE) WHERE "名前" IS NOT NULL;
CREATE TABLE "t2" (e BLOB PRIMARY KEY, amount NUMERIC NOT NULL REFERENCES snake_case_t ("名前") ON DELETE RESTRICT, id INTEGER, status BIGINT, length varchar (255), "código" varchar (255), value INTEGER UNIQUE, UNIQUE ("código", "e"), CONSTRAINT fk1 FOREIGN KEY ("id") REFERENCES snake_case_t ("名前"));
CREATE TABLE "hyphen-t" (
  "data" INT PRIMARY KEY, "CHECK", "名前" varchar (255) NOT NULL DEFAULT NULL, "Order" BIGINT DEFAULT CURRENT_TIMESTAMP REFERENCES t2 (status));
CREATE INDEX "hyphen-t_idx0" ON "hyphen-t" (data ASC);
CREATE INDEX "hyphen_t_idx1" ON "hyphen-t" ("CHECK" DESC, "Order");
CREATE INDEX "hyphen_t_idx2" ON "hyphen-t" ("CHECK");
CREATE TABLE logs (
  data REAL DEFAULT 'x',
  "updated" varchar (255) DEFAULT X'00',
  "x" INT,
  UNIQUE (data, x)
);
CREATE INDEX "logs_idx0" ON logs ("data" COLLATE NOCASE);
CREATE TABLE "t1" ([created] INT PRIMARY KEY COLLATE NOCASE,
  value VARCHAR(10) NOT NULL,
  UNIQUE (value, "created"),
  FOREIGN KEY ("created") REFERENCES [hyphen-t]
);
CREATE INDEX t1_idx0 ON t1 (lower(value));
CREATE UNIQUE INDEX t1_idx1 ON t1 ("created" COLLATE NOCASE);
CREATE INDEX t1_idx2 ON "t1" (created) WHERE created IS NOT NULL;
CREATE VIEW `v_snake_case_t0` AS -- c
  SELECT "名前" FROM `snake_case_t`;
