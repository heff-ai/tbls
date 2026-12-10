CREATE TABLE "users" (
  "id" TEXT CHECK /* c */ (((`name` + 1) * 2) > 0),
  "ü" CHARACTER(20) DEFAULT 'x' Check /* c */ ("id" BETWEEN 0 AND 10),
  `name` DECIMAL(10, 2));
CREATE INDEX "users_idx0" ON "users" (id COLLATE NOCASE) WHERE id IS NOT NULL;
CREATE INDEX users_idx1 ON "users" (name);
CREATE TABLE "t1" (
  id varchar (255) REFERENCES [users] (id), "col-1" NUMERIC, e BOOLEAN NOT NULL, "a b" double precision GENERATED ALWAYS AS (id || '') VIRTUAL, PRIMARY KEY ("col-1", [e])
);
CREATE INDEX t1_idx0 ON t1 ("a b" DESC);
CREATE INDEX t1_idx1 ON `t1` ("col-1" ASC, "a b");
CREATE INDEX `t1_idx2` ON t1 (lower("a b"), "a b");
CREATE TABLE "tags" (name INTEGER DEFAULT X'00', "from" TEXT UNIQUE, `Order` VARCHAR(10) DEFAULT (1 + 2), UNIQUE ("Order", `from`), CONSTRAINT fk2 FOREIGN KEY ("Order", name) REFERENCES `t1` ("a b", "e") ON UPDATE CASCADE
);
CREATE VIEW v_t10 AS	SELECT id FROM t1;
CREATE TRIGGER "trg_users" AFTER INSERT ON "users" BEGIN SELECT 1; END;
CREATE VIRTUAL TABLE fts_3 USING FTS5(a, b);
