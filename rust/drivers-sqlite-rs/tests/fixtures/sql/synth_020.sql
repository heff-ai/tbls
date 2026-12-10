CREATE TABLE CamelCase ("col-1" NUMERIC PRIMARY KEY DESC NOT NULL,
	CHECK ("col-1" BETWEEN 0 AND 10)
);
CREATE UNIQUE INDEX [CamelCase_idx0] ON [CamelCase] ("col-1" COLLATE NOCASE);
CREATE TABLE "t1" (
  `Title` PRIMARY KEY DESC, [type] double precision REFERENCES CamelCase ON DELETE NO ACTION, "post_id" varchar (255) CONSTRAINT ck CHECK (typeof("from") = 'text'), "from" INTEGER DEFAULT '<&>', `data` INTEGER UNIQUE);
CREATE INDEX t1_idx0 ON t1 ([from] COLLATE NOCASE);
CREATE VIEW v_t10 AS  SELECT post_id, "type", `data` FROM t1;
CREATE VIEW v_t11 AS SELECT [data], [type], "Title", [from], `post_id` FROM "t1";
CREATE VIEW [v_CamelCase2] AS SELECT "col-1" FROM `CamelCase` UNION ALL SELECT "col-1" FROM CamelCase;
