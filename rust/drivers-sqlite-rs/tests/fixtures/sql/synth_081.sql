CREATE TABLE "t1" ("CHECK" TEXT PRIMARY KEY,
	`key` varchar (255) UNIQUE,
	"Title" BIGINT DEFAULT '日本' CHECK  (((`length` + 1) * 2) > 0),
	value DECIMAL(10, 2) DEFAULT X'00',
	length VARCHAR(10) NOT NULL COLLATE NOCASE,
	[Order] TEXT
);
CREATE INDEX [t1_idx0] ON "t1" ("CHECK" DESC, [key]);
CREATE INDEX t1_idx1 ON t1 (Title DESC) WHERE "Title" IS NOT NULL;
CREATE TABLE docs (
  "código" INT PRIMARY KEY check ("código" != ''),
	CONSTRAINT tck CHECK (typeof("código") = 'text')
) WITHOUT ROWID;
CREATE INDEX "docs_idx0" ON docs (lower("código"), [código]) WHERE [código] IS NOT NULL;
CREATE INDEX "docs_idx1" ON `docs` ("código" COLLATE NOCASE) WHERE "código" IS NOT NULL;
CREATE INDEX docs_idx2 ON "docs" (lower("código"));
CREATE TABLE "Comments" (y BOOLEAN PRIMARY KEY CHECK /* c */ (y IS NOT NULL),
	[idx] INT DEFAULT TRUE UNIQUE
) WITHOUT ROWID;
CREATE TABLE snake_case_t (
  Title TEXT PRIMARY KEY,
  "col-1" BLOB NOT NULL,
  UNIQUE (Title, "col-1")
);
CREATE INDEX snake_case_t_idx0 ON [snake_case_t] ("col-1");
CREATE TABLE "テーブル" (
  amount BOOLEAN PRIMARY KEY UNIQUE,
  "idx" BIGINT,
  "Order" VARCHAR(10) DEFAULT (1 + 2),
  "col-1" TEXT,
  "CHECK" NOT NULL check	(amount
    > 0),
  z9 VARCHAR(10) DEFAULT 1.5 REFERENCES snake_case_t ("col-1"),
  id BIGINT DEFAULT '<&>' REFERENCES `Comments`);
