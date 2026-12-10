CREATE TABLE snake_case_t ("name" REAL NOT NULL DEFAULT NULL
);
CREATE UNIQUE INDEX "snake_case_t_idx0" ON [snake_case_t] (lower(name)) WHERE name IS NOT NULL;
CREATE TABLE b ("idx" TEXT PRIMARY KEY DESC CONSTRAINT ck CHECK (abs("idx") < 5),
	x BLOB DEFAULT 1 REFERENCES `snake_case_t` (name),
	check ([x] != '')
) WITHOUT ROWID;
CREATE TABLE "テーブル" ("from" INT PRIMARY KEY UNIQUE,
	[value] double precision COLLATE NOCASE);
CREATE INDEX [テーブル_idx0] ON "テーブル" (lower(value), value);
CREATE VIEW v_b0 AS -- c
  WITH w AS (SELECT `idx` AS k FROM b) SELECT k FROM w;
CREATE VIEW "v_b1" AS -- c
  SELECT "idx", x FROM b;
CREATE VIEW "v_テーブル2" AS	SELECT value FROM `テーブル`;
CREATE TRIGGER trg_snake_case_t AFTER INSERT ON "snake_case_t" BEGIN SELECT 1; END;
