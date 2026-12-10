CREATE TABLE Comments (
  "名前" DATETIME DEFAULT TRUE,
	"a b" INT GENERATED ALWAYS AS ("名前" || ''),
	body DECIMAL(10, 2),
	"amount" CHARACTER(20) NOT NULL Check  ((("body" + 1) * 2) > 0));
CREATE INDEX "Comments_idx0" ON "Comments" (body COLLATE NOCASE);
CREATE UNIQUE INDEX [Comments_idx1] ON Comments ("名前" ASC, `a b`);
CREATE INDEX Comments_idx2 ON Comments ("名前");
CREATE TABLE [hyphen-t] ("a b" INTEGER UNIQUE CONSTRAINT ck CHECK -- c
  (abs(updated) < 5) REFERENCES "Comments" (body) ON DELETE SET NULL,
	"x" ANY DEFAULT '日本' UNIQUE Check  ((updated >= 0 AND updated < 100)),
	"updated" REAL CONSTRAINT ck CHECK /* c */ (length("a b") > 9),
	PRIMARY KEY ([a b], "x")
) STRICT;
CREATE INDEX `hyphen_t_idx0` ON "hyphen-t" ("a b" DESC, `x`);
CREATE INDEX "hyphen_t_idx1" ON "hyphen-t" ("a b" ASC);
CREATE INDEX [hyphen_t_idx2] ON "hyphen-t" (x);
CREATE TABLE "posts" (
  "z9" BLOB PRIMARY KEY NOT NULL, "código" TEXT REFERENCES "hyphen-t" ("a b")
) WITHOUT ROWID;
CREATE TABLE items (
  "a b" double precision PRIMARY KEY CONSTRAINT ck CHECK ("a b" IS NOT NULL) REFERENCES "Comments" ("body") ON DELETE SET DEFAULT,
	[Title] BOOLEAN NOT NULL Check
  ("a b" IS NOT NULL),
	CONSTRAINT fk3 FOREIGN KEY ("a b", [Title]) REFERENCES Comments ([body], "amount") ON UPDATE SET NULL MATCH SIMPLE);
CREATE UNIQUE INDEX items_idx0 ON items (Title DESC) WHERE Title IS NOT NULL;
CREATE UNIQUE INDEX "items_idx1" ON items (Title);
CREATE TABLE "t2" (
  "Order" double precision PRIMARY KEY UNIQUE,
	x VARCHAR(10) NOT NULL Check /* c */ (check_col BETWEEN 0 AND 10),
	"check_col" BOOLEAN DEFAULT '<&>',
	UNIQUE (check_col, "Order"),
	CONSTRAINT tck CHECK ([x] > 0),
	CONSTRAINT fk4 FOREIGN KEY ([check_col], "Order") REFERENCES Comments ("名前", amount) ON UPDATE NO ACTION
);
CREATE UNIQUE INDEX t2_idx0 ON "t2" (lower("check_col"), [check_col]);
CREATE TABLE docs (
  data BLOB DEFAULT 'x', CHECK (length(data) > 7)
);
CREATE INDEX "docs_idx0" ON `docs` (data DESC);
CREATE VIEW v_items0 AS	SELECT Title, "a b" FROM items;
