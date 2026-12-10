-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "items" ("length" TEXT,
  CONSTRAINT tck CHECK ("length" > 0));
CREATE INDEX "items_idx0" ON items ("length" COLLATE NOCASE);
CREATE TABLE [posts] (
  "body" VARCHAR(10) PRIMARY KEY check /* c */ ("código" != ''),
  "código" INTEGER GENERATED ALWAYS AS ("body" || '') STORED,
  "key" CHARACTER(20) CONSTRAINT ck CHECK -- c
  (length("key") > 4)
) WITHOUT ROWID;
CREATE INDEX posts_idx0 ON [posts] ([body]);
CREATE INDEX posts_idx1 ON posts ("key" ASC);
CREATE UNIQUE INDEX posts_idx2 ON posts ("body");
CREATE TABLE "docs" (
  Title INTEGER,
	name INT NOT NULL REFERENCES "posts" ("código"),
	[é] INTEGER DEFAULT TRUE REFERENCES posts
) STRICT;
CREATE TABLE snake_case_t ("col-1" REAL PRIMARY KEY NOT NULL,
	"key" REAL,
	body ANY CHECK -- c
  (abs([type]) < 5),
	`Order` INT,
	"type" INT,
	check_col REAL REFERENCES "posts" ("código") ON DELETE RESTRICT,
	"CHECK" INT,
	UNIQUE ("Order", "col-1"),
	CONSTRAINT fk3 FOREIGN KEY ("CHECK", `col-1`) REFERENCES [docs] ("Title", "é")
) STRICT;
CREATE UNIQUE INDEX snake_case_t_idx0 ON snake_case_t (lower("type"), [type]) WHERE "type" IS NOT NULL;
CREATE UNIQUE INDEX "snake_case_t_idx1" ON "snake_case_t" ("type");
CREATE INDEX snake_case_t_idx2 ON snake_case_t (`check_col` ASC) WHERE check_col IS NOT NULL;
CREATE TABLE logs (`idx` TEXT PRIMARY KEY NOT NULL UNIQUE, "a b" BLOB check /* c */ ("a b" LIKE '%(%') REFERENCES snake_case_t ON DELETE SET DEFAULT, CHECK ("a b" IS NOT NULL));
CREATE VIEW "v_docs0" AS	SELECT Title FROM `docs`;
CREATE VIEW [v_docs1] AS SELECT name FROM "docs";
