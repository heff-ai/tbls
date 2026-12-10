-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE t1 (z9 TEXT PRIMARY KEY CONSTRAINT ck CHECK /* c */ ("z9" IN (1, 2, 3)), [é] varchar (255), "Order" VARCHAR(10) COLLATE NOCASE, data CHARACTER(20), "type" varchar (255), "from" NOT NULL CHECK /* c */ (typeof(data) = 'text'), UNIQUE ("type", `é`));
CREATE INDEX t1_idx0 ON t1 (lower(z9), z9);
CREATE TABLE a (`user_id` TEXT,
	"updated" ANY REFERENCES t1 ("type")) STRICT;
CREATE VIEW v_t10 AS SELECT "z9" FROM t1 UNION ALL SELECT z9 FROM "t1";
CREATE TRIGGER trg_t1 AFTER INSERT ON t1 BEGIN SELECT 1; END;
