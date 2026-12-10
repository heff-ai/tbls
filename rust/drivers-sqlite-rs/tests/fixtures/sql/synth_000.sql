-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE `notes` ("post_id" TEXT CHECK
  (data BETWEEN 0 AND 10), data BLOB NOT NULL CONSTRAINT ck CHECK
  (`post_id` IS NOT NULL), [check_col] TEXT NOT NULL CHECK (length(check_col) > 4), PRIMARY KEY (data, post_id)) WITHOUT ROWID;
CREATE UNIQUE INDEX "notes_idx0" ON notes (check_col COLLATE NOCASE);
CREATE TABLE "docs" (
  "Title" BLOB PRIMARY KEY CHECK (((`Title` + 1) * 2) > 0) COLLATE NOCASE, "idx" DECIMAL(10, 2) DEFAULT '' Check /* c */ (Title
    > 0), "check_col" double precision Check ("Title" IS NOT NULL), id INT DEFAULT (datetime('now')) COLLATE NOCASE, CHECK ([Title] IN (1, 2, 3))
) WITHOUT ROWID;
CREATE INDEX docs_idx0 ON `docs` (check_col DESC);
CREATE INDEX docs_idx1 ON "docs" ("check_col" COLLATE NOCASE) WHERE "check_col" IS NOT NULL;
CREATE INDEX "docs_idx2" ON docs ("check_col", "idx") WHERE check_col IS NOT NULL;
CREATE TABLE t1 ("ü" DECIMAL(10, 2) PRIMARY KEY, CHECK ([ü] IN (1, 2, 3)));
CREATE INDEX "t1_idx0" ON t1 ([ü] DESC);
CREATE TABLE logs (
  status REAL PRIMARY KEY DESC,
	"created" INTEGER check (status LIKE '%(%'),
	UNIQUE (status, created)) STRICT;
CREATE TABLE "Ünï" (e INTEGER PRIMARY KEY DESC NOT NULL REFERENCES t1 ("ü") ON DELETE SET NULL, `id` REAL, "key" BLOB, FOREIGN KEY ("e", id) REFERENCES [notes]) STRICT;
CREATE UNIQUE INDEX `Ünï_idx0` ON "Ünï" (id ASC, "key");
CREATE INDEX "Ünï_idx1" ON "Ünï" (lower("e"), "e");
CREATE UNIQUE INDEX "Ünï_idx2" ON [Ünï] (lower(id), id);
