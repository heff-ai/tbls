CREATE TABLE "CamelCase" (check_col DEFAULT 'x',
	status DECIMAL(10, 2) CONSTRAINT ck CHECK -- c
  ([status] LIKE '%(%'),
	body varchar (255) GENERATED ALWAYS AS (`check_col` || '') VIRTUAL,
	y NUMERIC UNIQUE,
	PRIMARY KEY ("status", "check_col")
);
CREATE TABLE `t1` (
  "CHECK" BLOB NOT NULL REFERENCES `CamelCase` ("status") ON DELETE CASCADE,
  "a b" BOOLEAN DEFAULT 'x',
  CONSTRAINT tck CHECK (abs("a b") < 5),
  CONSTRAINT fk1 FOREIGN KEY ("a b", "CHECK") REFERENCES CamelCase (body, check_col) ON UPDATE SET DEFAULT);
CREATE TABLE items ("ü" BOOLEAN PRIMARY KEY NOT NULL,
  check_col INTEGER DEFAULT 0 CHECK  (check_col != ''),
  "col-1" CHECK  ("check_col" IS NOT NULL),
  "Title" CHARACTER(20) check -- c
  ("Title"
    > 0)) WITHOUT ROWID;
CREATE INDEX items_idx0 ON `items` ("ü");
CREATE INDEX `items_idx1` ON items (`Title` DESC, `col-1`) WHERE [Title] IS NOT NULL;
CREATE TABLE users (
  "type" INT PRIMARY KEY,
	body INT DEFAULT 0 REFERENCES items ("ü"),
	CONSTRAINT fk3 FOREIGN KEY ("type", body) REFERENCES `t1` ("CHECK", `a b`)
);
CREATE INDEX "users_idx0" ON `users` (body COLLATE NOCASE);
CREATE INDEX users_idx1 ON users (lower("type"), "type") WHERE "type" IS NOT NULL;
CREATE INDEX users_idx2 ON users (lower(body), [body]);
CREATE TABLE [orders] (`y` NUMERIC PRIMARY KEY);
CREATE INDEX orders_idx0 ON orders (y DESC) WHERE "y" IS NOT NULL;
CREATE VIEW "v_t10" AS	SELECT t.[CHECK] AS c0, u."type" AS c1 FROM t1 AS t  LEFT JOIN users AS u ON 1 = 1;
