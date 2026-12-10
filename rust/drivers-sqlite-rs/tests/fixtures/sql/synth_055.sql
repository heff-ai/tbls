CREATE TABLE `テーブル` (
  "idx" ANY PRIMARY KEY COLLATE NOCASE, CONSTRAINT tck CHECK (`idx` IN (1, 2, 3))
) STRICT;
CREATE UNIQUE INDEX "テーブル_idx0" ON "テーブル" ("idx" ASC);
CREATE TABLE snake_case_t ("ü" varchar (255) NOT NULL DEFAULT 'it''s',
  x BOOLEAN NOT NULL DEFAULT -1 check (abs("código") < 5),
  body DECIMAL(10, 2),
  "código" varchar (255) DEFAULT (1 + 2),
  "a b" DATETIME NOT NULL DEFAULT 'x',
  Title double precision DEFAULT 'it''s' CONSTRAINT ck CHECK	("x" IS NOT NULL)
);
CREATE TABLE notes (
  [data] BIGINT DEFAULT 1.5 REFERENCES [snake_case_t] (body),
	`ü` UNIQUE,
	"col-1" VARCHAR(10) check (length([amount]) > 4),
	`length` CHARACTER(20) NOT NULL REFERENCES "テーブル",
	`amount` TEXT COLLATE NOCASE,
	`id` INT REFERENCES snake_case_t (x)
);
CREATE TABLE `t1` (
  "key" VARCHAR(10) PRIMARY KEY NOT NULL
);
CREATE TABLE "hyphen-t" ("ü" double precision NOT NULL,
	x INTEGER GENERATED ALWAYS AS (`ü` || '') VIRTUAL,
	"key" DATETIME,
	PRIMARY KEY ("key", "ü")
);
CREATE INDEX `hyphen_t_idx0` ON "hyphen-t" ("key" COLLATE NOCASE, x);
CREATE INDEX [hyphen-t_idx1] ON "hyphen-t" (lower("key")) WHERE "key" IS NOT NULL;
CREATE TABLE "posts" (
  `a b` TEXT REFERENCES t1 ("key"), "post_id" INT DEFAULT '<&>' UNIQUE, amount TEXT UNIQUE, PRIMARY KEY (post_id, [a b])
);
CREATE UNIQUE INDEX posts_idx0 ON posts ("a b" DESC);
CREATE UNIQUE INDEX `posts_idx1` ON "posts" ("a b");
