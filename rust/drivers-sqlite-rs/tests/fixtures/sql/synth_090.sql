CREATE TABLE [docs] (data DECIMAL(10, 2) PRIMARY KEY NOT NULL,
  "from" DEFAULT -1,
  user_id VARCHAR(10),
  "a b" BIGINT GENERATED ALWAYS AS (data || ''),
  `Order` NUMERIC DEFAULT CURRENT_TIMESTAMP UNIQUE,
  UNIQUE ("a b", `Order`)
);
CREATE TABLE "Ünï" (
  id INTEGER PRIMARY KEY AUTOINCREMENT check	("from" IN (1, 2, 3)),
	[data] DATETIME COLLATE NOCASE,
	"from" VARCHAR(10) NOT NULL check ("from" BETWEEN 0 AND 10),
	UNIQUE (`data`, [from])
);
CREATE INDEX "Ünï_idx0" ON "Ünï" ("from" COLLATE NOCASE);
CREATE INDEX "Ünï_idx1" ON "Ünï" (lower(id)) WHERE id IS NOT NULL;
CREATE INDEX "Ünï_idx2" ON "Ünï" ("from" ASC);
CREATE TABLE `logs` (amount DECIMAL(10, 2) PRIMARY KEY UNIQUE REFERENCES "Ünï" (data) ON DELETE NO ACTION,
  z9 INT NOT NULL DEFAULT (1 + 2),
  "data" INTEGER NOT NULL UNIQUE,
  "name" VARCHAR(10) CHECK ((("name" + 1) * 2) > 0),
  `código` REAL CHECK /* c */ (length("name") > 3),
  "idx" BOOLEAN DEFAULT X'00',
  body BIGINT NOT NULL DEFAULT 0 UNIQUE REFERENCES "Ünï" ON DELETE CASCADE,
  UNIQUE ("body", "idx"),
  CONSTRAINT fk2 FOREIGN KEY (body, "idx") REFERENCES "Ünï" (id, data) ON UPDATE SET DEFAULT
) WITHOUT ROWID;
CREATE TABLE "テーブル" (status BLOB PRIMARY KEY NOT NULL UNIQUE Check /* c */ (((status + 1) * 2) > 0),
	y VARCHAR(10) DEFAULT NULL COLLATE NOCASE,
	Title DATETIME
);
CREATE INDEX "テーブル_idx0" ON "テーブル" (Title COLLATE NOCASE, status);
CREATE TABLE tags (
  created REAL PRIMARY KEY, x BLOB, [post_id] TEXT NOT NULL COLLATE NOCASE, "status" REAL, "ü" INTEGER Check	(created IN (1, 2, 3)), UNIQUE (status, "x"), CONSTRAINT fk4 FOREIGN KEY (created, status) REFERENCES "Ünï" (data, `from`) MATCH SIMPLE
) STRICT;
CREATE INDEX "tags_idx0" ON tags (lower("post_id"), `post_id`);
CREATE INDEX tags_idx1 ON [tags] (lower([x]));
CREATE INDEX tags_idx2 ON `tags` (lower([x])) WHERE x IS NOT NULL;
CREATE VIEW v_docs0 AS SELECT "Order", "a b", "user_id", "from" FROM "docs";
CREATE VIEW `v_Ünï1` AS
  SELECT t.id AS c0, u.`created` AS c1 FROM "Ünï" AS t -- c
  LEFT JOIN tags AS u ON 1 = 1;
CREATE TRIGGER "trg_Ünï" AFTER INSERT ON "Ünï" BEGIN SELECT 1; END;
