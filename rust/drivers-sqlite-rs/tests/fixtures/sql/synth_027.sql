CREATE TABLE b (
  [created] REAL PRIMARY KEY NOT NULL,
	"updated" BLOB NOT NULL DEFAULT X'00' UNIQUE check (e > 0),
	`key` TEXT COLLATE NOCASE,
	[e] ANY COLLATE NOCASE,
	UNIQUE (e, "key"),
	CHECK ("updated" BETWEEN 0 AND 10)) STRICT, WITHOUT ROWID;
CREATE INDEX b_idx0 ON b (updated);
CREATE INDEX b_idx1 ON b ([updated] ASC, [key]);
CREATE TABLE "tags" (
  x varchar (255) PRIMARY KEY DESC,
	"idx" DATETIME CONSTRAINT ck CHECK /* c */ (typeof("x") = 'text'),
	CONSTRAINT fk1 FOREIGN KEY ("idx", "x") REFERENCES b (e, "created") ON UPDATE SET DEFAULT
) WITHOUT ROWID;
CREATE INDEX "tags_idx0" ON tags (lower("idx"), "idx");
CREATE UNIQUE INDEX tags_idx1 ON [tags] ("idx") WHERE "idx" IS NOT NULL;
CREATE INDEX "tags_idx2" ON tags ([idx] DESC);
CREATE TABLE "hyphen-t" (
  [from] REAL DEFAULT 0,
	"é" BLOB check  (typeof("a b") = 'text') REFERENCES b (created),
	[post_id] REAL,
	"x" INTEGER,
	"z9" ANY,
	[a b] ANY DEFAULT (1 + 2),
	"código" TEXT) STRICT;
CREATE INDEX hyphen_t_idx0 ON "hyphen-t" ("código" DESC);
CREATE UNIQUE INDEX hyphen_t_idx1 ON "hyphen-t" ("z9" COLLATE NOCASE);
CREATE TABLE t2 (
  [body] DATETIME PRIMARY KEY,
  x GENERATED ALWAYS AS (body || '') STORED,
  [user_id] INT DEFAULT '<&>' UNIQUE COLLATE NOCASE REFERENCES b,
  Title DATETIME DEFAULT '',
  CONSTRAINT fk3 FOREIGN KEY (x, `body`) REFERENCES tags ("idx", "x") ON UPDATE RESTRICT
);
CREATE INDEX "t2_idx0" ON t2 ("user_id");
CREATE INDEX "t2_idx1" ON t2 ("x" ASC);
CREATE TABLE "テーブル" (id INTEGER PRIMARY KEY,
  `amount` INTEGER DEFAULT TRUE UNIQUE REFERENCES tags,
  "name" BIGINT
);
CREATE VIEW `v_t20` AS	SELECT `body`, x, "Title" FROM "t2";
CREATE VIEW `v_b1` AS SELECT updated, "key", `created`, `e` FROM b;
CREATE TRIGGER trg_b AFTER INSERT ON "b" BEGIN SELECT 1; END;
CREATE VIRTUAL TABLE fts_3 USING fts4(a, b);
