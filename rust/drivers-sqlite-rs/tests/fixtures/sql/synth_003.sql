-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "Ünï" ("idx" BOOLEAN PRIMARY KEY NOT NULL,
	"key" DATETIME UNIQUE CHECK	(`key` IS NOT NULL)
);
CREATE TABLE Comments ("key" CHARACTER(20) NOT NULL,
  created NUMERIC DEFAULT NULL,
  check_col TEXT NOT NULL,
  "é" DECIMAL(10, 2) UNIQUE Check  (typeof(status) = 'text'),
  length INT REFERENCES "Ünï" ("key"),
  `value` CHARACTER(20) DEFAULT 'x' CHECK (typeof("key") = 'text'),
  "status" varchar (255) DEFAULT '<&>' REFERENCES "Ünï" ON DELETE NO ACTION,
  PRIMARY KEY ("created", "é"),
  UNIQUE (`é`, "status"),
  CONSTRAINT tck CHECK (((status + 1) * 2) > 0)
) WITHOUT ROWID;
CREATE UNIQUE INDEX [Comments_idx0] ON [Comments] ([status] DESC, "é");
CREATE INDEX Comments_idx1 ON "Comments" (check_col DESC, "value");
CREATE TABLE "a" (status DECIMAL(10, 2) PRIMARY KEY NOT NULL CHECK	(length("col-1") > 4) COLLATE NOCASE REFERENCES Comments (status), `col-1` INTEGER NOT NULL REFERENCES Comments ("created") ON DELETE RESTRICT);
CREATE INDEX a_idx0 ON "a" ("status");
CREATE INDEX `a_idx1` ON a ("col-1", status) WHERE "col-1" IS NOT NULL;
CREATE UNIQUE INDEX "a_idx2" ON `a` ("status");
CREATE TABLE "hyphen-t" (
  `名前` REAL
);
CREATE INDEX hyphen_t_idx0 ON "hyphen-t" ("名前") WHERE "名前" IS NOT NULL;
CREATE INDEX hyphen_t_idx1 ON "hyphen-t" ([名前] DESC);
CREATE TABLE t2 ("é" DATETIME DEFAULT '' REFERENCES "Ünï" ("idx") ON DELETE SET DEFAULT,
  y DATETIME check (created LIKE '%(%') COLLATE NOCASE,
  [amount] double precision,
  value BLOB DEFAULT '日本' COLLATE NOCASE,
  "data" REAL DEFAULT TRUE,
  created DECIMAL(10, 2) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  check ((([created] + 1) * 2) > 0),
  CONSTRAINT fk4 FOREIGN KEY ([data]) REFERENCES "hyphen-t" ("名前")
);
CREATE INDEX `t2_idx0` ON [t2] (y, "data");
CREATE UNIQUE INDEX t2_idx1 ON "t2" (lower("created"), created);
CREATE VIEW v_a0 AS -- c
  SELECT "col-1" FROM a;
CREATE VIEW "v_t21" AS
  SELECT t."é" AS c0, u.[status] AS c1 FROM [t2] AS t /* c */ LEFT JOIN a AS u ON 1 = 1;
CREATE VIEW v_Comments2 AS SELECT [length] FROM [Comments];
CREATE TRIGGER trg_a AFTER INSERT ON a BEGIN SELECT 1; END;
