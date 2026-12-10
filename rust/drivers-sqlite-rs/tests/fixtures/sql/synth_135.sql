CREATE TABLE items (check_col NUMERIC NOT NULL,
	created CHARACTER(20) DEFAULT 1.5 UNIQUE,
	e INTEGER,
	length varchar (255) GENERATED ALWAYS AS ([check_col] || '') STORED,
	"CHECK" REAL,
	user_id BIGINT UNIQUE CONSTRAINT ck CHECK
  ((([user_id] + 1) * 2) > 0)
);
CREATE UNIQUE INDEX items_idx0 ON items (lower("CHECK")) WHERE "CHECK" IS NOT NULL;
CREATE INDEX "items_idx1" ON items ("CHECK") WHERE `CHECK` IS NOT NULL;
CREATE INDEX [items_idx2] ON items ("user_id" DESC);
CREATE TABLE posts (
  "data" TEXT DEFAULT '日本'
) STRICT;
CREATE TABLE CamelCase ("código" INT PRIMARY KEY DESC NOT NULL UNIQUE,
	e REAL NOT NULL,
	body BOOLEAN DEFAULT -1 REFERENCES items ("check_col") ON DELETE SET DEFAULT,
	`data` varchar (255) DEFAULT '日本' REFERENCES items (check_col),
	Title BLOB NOT NULL,
	"from" DECIMAL(10, 2) DEFAULT '',
	post_id REAL DEFAULT '日本'
);
CREATE INDEX [CamelCase_idx0] ON "CamelCase" (lower(data));
CREATE INDEX CamelCase_idx1 ON "CamelCase" (`from` DESC);
CREATE UNIQUE INDEX "CamelCase_idx2" ON CamelCase ("código" COLLATE NOCASE);
CREATE VIEW v_posts0 AS -- c
  SELECT t.data AS c0, u.`check_col` AS c1 FROM posts AS t -- c
  LEFT JOIN items AS u ON 1 = 1;
CREATE VIEW "v_items1" AS  WITH w AS (SELECT check_col AS k FROM items) SELECT k FROM w;
CREATE VIEW "v_CamelCase2" AS	WITH w AS (SELECT "código" AS k FROM "CamelCase") SELECT k FROM w;
