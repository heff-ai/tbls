CREATE TABLE orders (`value` BOOLEAN DEFAULT TRUE COLLATE NOCASE, "é" NUMERIC CONSTRAINT ck CHECK (y != ''), [post_id] VARCHAR(10) check  (typeof(post_id) = 'text'), "ü" varchar (255), "Order" VARCHAR(10) GENERATED ALWAYS AS (value || ''), y INT DEFAULT '<&>', PRIMARY KEY ("y", "ü")
);
CREATE INDEX orders_idx0 ON orders (`value` ASC);
CREATE INDEX `orders_idx1` ON `orders` ("Order" COLLATE NOCASE, `é`);
CREATE INDEX "orders_idx2" ON "orders" (lower(y));
CREATE TABLE t2 (
  "col-1" REAL Check	("idx" IN (1, 2, 3)), "idx" BIGINT, [z9] VARCHAR(10) Check (((z9 + 1) * 2) > 0), UNIQUE ("idx", z9)
);
CREATE UNIQUE INDEX t2_idx0 ON [t2] ("idx" DESC) WHERE "idx" IS NOT NULL;
CREATE INDEX "t2_idx1" ON "t2" (z9, "idx");
CREATE INDEX t2_idx2 ON t2 (lower("idx"), "idx");
CREATE TABLE "t1" (
  id BOOLEAN,
	amount VARCHAR(10) DEFAULT (1 + 2) UNIQUE CHECK /* c */ (([created] >= 0 AND [created] < 100)),
	z9 VARCHAR(10) REFERENCES t2 ("idx"),
	created TEXT,
	Title double precision NOT NULL UNIQUE,
	data DATETIME UNIQUE,
	"updated" VARCHAR(10) NOT NULL DEFAULT X'00',
	PRIMARY KEY ("data", [amount]),
	UNIQUE ("id", amount),
	CONSTRAINT fk2 FOREIGN KEY (created, "updated") REFERENCES t2 ("col-1", z9)
);
CREATE TRIGGER trg_t1 AFTER INSERT ON "t1" BEGIN SELECT 1; END;
