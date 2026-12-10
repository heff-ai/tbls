CREATE TABLE t1 (Title BIGINT PRIMARY KEY, `a b` DECIMAL(10, 2), `length` BOOLEAN, "名前" DECIMAL(10, 2), [y] VARCHAR(10) NOT NULL UNIQUE CHECK /* c */ ("a b" IN (1, 2, 3)), "name" NUMERIC NOT NULL DEFAULT '' UNIQUE, UNIQUE (name, length));
CREATE INDEX t1_idx0 ON t1 (length) WHERE "length" IS NOT NULL;
CREATE TABLE docs (
  "ü" CHARACTER(20) NOT NULL DEFAULT '', "updated" BOOLEAN NOT NULL, [from] varchar (255) DEFAULT 1 REFERENCES t1, [body] DATETIME NOT NULL, "é" INTEGER, `data` DATETIME NOT NULL, PRIMARY KEY ("data", "ü"), CHECK (data
    > 0)
);
CREATE UNIQUE INDEX `docs_idx0` ON docs ("é");
CREATE TABLE [logs] (`Order` INTEGER NOT NULL DEFAULT 0 CHECK ("ü" != ''),
  [updated] BOOLEAN check (updated > 0) REFERENCES docs ("ü"),
  "ü" BOOLEAN NOT NULL DEFAULT NULL CHECK /* c */ (abs([x]) < 5) REFERENCES [t1] (`length`) ON DELETE NO ACTION,
  x BLOB NOT NULL UNIQUE Check ("key" != ''),
  z9 NUMERIC COLLATE NOCASE,
  "key" DECIMAL(10, 2) NOT NULL DEFAULT 1,
  UNIQUE (x, "ü")
);
CREATE UNIQUE INDEX "logs_idx0" ON logs ("updated" ASC, x) WHERE updated IS NOT NULL;
CREATE INDEX logs_idx1 ON logs (lower(x), x) WHERE `x` IS NOT NULL;
CREATE INDEX logs_idx2 ON logs (z9 ASC);
CREATE TABLE "テーブル" (
  "idx" REAL PRIMARY KEY CHECK (length("idx") > 9) REFERENCES logs ("Order") ON DELETE RESTRICT, "updated" REAL NOT NULL UNIQUE check
  (x BETWEEN 0 AND 10), x BIGINT DEFAULT TRUE, `é` DECIMAL(10, 2) DEFAULT 0
) WITHOUT ROWID;
CREATE UNIQUE INDEX "テーブル_idx0" ON "テーブル" ([x]);
CREATE INDEX "テーブル_idx1" ON "テーブル" (x DESC);
CREATE VIEW v_t10 AS SELECT Title FROM t1 UNION ALL SELECT `Title` FROM t1;
CREATE TRIGGER [trg_テーブル] AFTER INSERT ON "テーブル" BEGIN SELECT 1; END;
