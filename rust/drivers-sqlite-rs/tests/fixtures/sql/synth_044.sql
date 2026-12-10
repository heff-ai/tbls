CREATE TABLE t2 (
  length INTEGER PRIMARY KEY NOT NULL,
	status BIGINT,
	"código" TEXT,
	z9 double precision,
	"idx" INTEGER,
	post_id varchar (255) GENERATED ALWAYS AS ([length] || '') VIRTUAL
);
CREATE INDEX t2_idx0 ON t2 ("length", "idx") WHERE [length] IS NOT NULL;
CREATE UNIQUE INDEX [t2_idx1] ON t2 ("idx" DESC);
CREATE VIEW v_t20 AS -- c
  SELECT z9, "status", `length`, "post_id", `idx`, "código" FROM t2;
CREATE TRIGGER [trg_t2] AFTER INSERT ON [t2] BEGIN SELECT 1; END;
