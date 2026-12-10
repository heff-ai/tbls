CREATE TABLE "hyphen-t" ("y" REAL PRIMARY KEY,
	"Order" TEXT) STRICT, WITHOUT ROWID;
CREATE INDEX "hyphen-t_idx0" ON `hyphen-t` (lower("Order"));
CREATE INDEX [hyphen_t_idx1] ON "hyphen-t" (lower(y));
CREATE INDEX "hyphen-t_idx2" ON "hyphen-t" (lower("y"));
CREATE TABLE [posts] (
  "key" PRIMARY KEY NOT NULL, "type" BLOB UNIQUE check
  ("key" LIKE '%(%') REFERENCES "hyphen-t" ON DELETE SET DEFAULT, "value" BLOB CONSTRAINT ck CHECK
  (value LIKE '%(%')
);
CREATE INDEX "posts_idx0" ON `posts` ([key]);
CREATE INDEX posts_idx1 ON [posts] ("type" COLLATE NOCASE) WHERE "type" IS NOT NULL;
CREATE VIEW "v_posts0" AS SELECT value, "key" FROM posts;
CREATE VIEW v_posts1 AS SELECT "type" FROM posts;
