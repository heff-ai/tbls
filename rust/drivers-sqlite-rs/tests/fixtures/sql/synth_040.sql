CREATE TABLE "posts" (
  post_id NUMERIC DEFAULT '日本' UNIQUE
);
CREATE INDEX posts_idx0 ON "posts" ("post_id" ASC);
CREATE INDEX `posts_idx1` ON [posts] (lower(post_id), post_id);
CREATE UNIQUE INDEX posts_idx2 ON [posts] (`post_id` COLLATE NOCASE);
CREATE TABLE b ("col-1" VARCHAR(10),
  "a b" BIGINT,
  name INT GENERATED ALWAYS AS ("col-1" || '') STORED,
  "id" BLOB NOT NULL,
  "名前" REFERENCES `posts` ("post_id") ON DELETE RESTRICT,
  "key" DATETIME CONSTRAINT ck CHECK  (name IS NOT NULL) REFERENCES posts (post_id) ON DELETE NO ACTION,
  "from" BOOLEAN,
  UNIQUE ("id", name)
);
CREATE INDEX b_idx0 ON [b] (`名前` ASC);
CREATE INDEX "b_idx1" ON "b" ([name] COLLATE NOCASE);
CREATE UNIQUE INDEX b_idx2 ON `b` (`名前`);
CREATE TABLE "テーブル" (
  "名前" CHARACTER(20) PRIMARY KEY DESC NOT NULL, "type" BIGINT NOT NULL, z9 NUMERIC DEFAULT 1 REFERENCES b (name), [col-1] BOOLEAN, CHECK (length("type") > 3), CONSTRAINT fk2 FOREIGN KEY ("col-1", "z9") REFERENCES "b" ("a b", "名前")
) WITHOUT ROWID;
CREATE TABLE `Ünï` (check_col INT PRIMARY KEY NOT NULL, CONSTRAINT tck CHECK (typeof("check_col") = 'text')
);
CREATE INDEX "Ünï_idx0" ON "Ünï" (lower("check_col"));
CREATE TABLE [CamelCase] (name TEXT NOT NULL,
  "user_id" INTEGER NOT NULL,
  "col-1" INTEGER NOT NULL DEFAULT TRUE Check -- c
  (name IS NOT NULL) COLLATE NOCASE,
  "key" BLOB REFERENCES [Ünï] ("check_col"),
  check ("user_id" IS NOT NULL),
  CONSTRAINT fk4 FOREIGN KEY ("user_id", "key") REFERENCES "テーブル" ("type", "名前") MATCH SIMPLE
) STRICT;
CREATE VIRTUAL TABLE fts_4 USING fts5(a, b);
