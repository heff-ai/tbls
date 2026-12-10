CREATE TABLE [Comments] ("post_id" TEXT NOT NULL CONSTRAINT ck CHECK (abs(z9) < 5),
	"data" DATETIME DEFAULT '',
	z9 NUMERIC DEFAULT TRUE UNIQUE CHECK	((("key" + 1) * 2) > 0),
	`key` REAL DEFAULT CURRENT_TIMESTAMP CHECK (post_id IN (1, 2, 3)),
	Title double precision NOT NULL DEFAULT '<&>' Check  (`data` != ''),
	UNIQUE ("Title", "key"));
CREATE UNIQUE INDEX Comments_idx0 ON Comments (lower([key]));
CREATE TABLE a ("código" BIGINT PRIMARY KEY REFERENCES Comments (`z9`), z9 BLOB GENERATED ALWAYS AS ("código" || '') VIRTUAL, "CHECK" CHARACTER(20), "idx" TEXT NOT NULL CHECK (length([idx]) > 4) REFERENCES `Comments` (post_id) ON DELETE SET NULL, "updated" NUMERIC Check
  (`idx` LIKE '%(%') COLLATE NOCASE, CONSTRAINT fk1 FOREIGN KEY ("código", "updated") REFERENCES "Comments" ("key", `data`) ON UPDATE NO ACTION);
CREATE UNIQUE INDEX "a_idx0" ON "a" (z9 DESC);
CREATE INDEX [a_idx1] ON "a" ("idx" COLLATE NOCASE, "código");
CREATE INDEX "a_idx2" ON a ([código]) WHERE "código" IS NOT NULL;
CREATE TABLE "hyphen-t" (status,
  name varchar (255) NOT NULL,
  "from" BLOB,
  "col-1" DATETIME,
  `type` CHARACTER(20) NOT NULL check /* c */ (typeof("status") = 'text') COLLATE NOCASE REFERENCES a,
  "y" TEXT NOT NULL,
  CHECK ("col-1" > 0));
CREATE INDEX "hyphen-t_idx0" ON `hyphen-t` (status);
CREATE UNIQUE INDEX [hyphen_t_idx1] ON "hyphen-t" (lower("from"));
CREATE TRIGGER trg_Comments AFTER INSERT ON "Comments" BEGIN SELECT 1; END;
