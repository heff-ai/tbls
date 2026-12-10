CREATE TABLE users (
  "CHECK" TEXT, "Title" NUMERIC, UNIQUE ("Title", [CHECK]), CHECK (abs(Title) < 5));
CREATE INDEX [users_idx0] ON users ("CHECK" COLLATE NOCASE);
CREATE INDEX users_idx1 ON "users" ([CHECK]);
CREATE TABLE "b" (created PRIMARY KEY DESC CONSTRAINT ck CHECK	(typeof("e") = 'text'),
  "código" varchar (255) GENERATED ALWAYS AS ("created" || '') VIRTUAL,
  "e" VARCHAR(10) DEFAULT '日本' REFERENCES users (Title),
  `é` DATETIME DEFAULT 0 CHECK ([e] BETWEEN 0 AND 10),
  status INTEGER,
  UNIQUE (created, status),
  CHECK ("código" IS NOT NULL));
CREATE UNIQUE INDEX "b_idx0" ON `b` (created, `e`);
CREATE UNIQUE INDEX "b_idx1" ON "b" ("created" DESC) WHERE [created] IS NOT NULL;
CREATE INDEX b_idx2 ON b (lower(e));
CREATE TABLE "hyphen-t" (
  "amount" DEFAULT NULL UNIQUE,
  [type] BIGINT NOT NULL Check
  (amount > 0),
  "a b" BOOLEAN,
  post_id REAL);
CREATE TABLE docs (x CHARACTER(20),
	"name" double precision DEFAULT (1 + 2),
	"a b" varchar (255) DEFAULT '日本',
	id DATETIME NOT NULL DEFAULT '日本',
	"idx" CHARACTER(20) REFERENCES users (Title)
);
CREATE INDEX docs_idx0 ON [docs] (lower(`idx`));
CREATE INDEX "docs_idx1" ON "docs" (x ASC, name);
CREATE TABLE snake_case_t ("CHECK" varchar (255) PRIMARY KEY, user_id CHARACTER(20) DEFAULT (datetime('now')), "body" REAL UNIQUE, "updated" CHARACTER(20) NOT NULL DEFAULT 1.5 COLLATE NOCASE, `y` VARCHAR(10) GENERATED ALWAYS AS ("CHECK" || '') STORED, "x" REAL REFERENCES "users" ("CHECK") ON DELETE NO ACTION, e varchar (255)
);
CREATE INDEX snake_case_t_idx0 ON snake_case_t (y);
CREATE VIEW v_docs0 AS SELECT "x", "id", "name", "idx", "a b" FROM "docs";
CREATE VIEW v_hyphen_t1 AS -- c
  SELECT "amount" FROM "hyphen-t" UNION ALL SELECT amount FROM [hyphen-t];
