CREATE TABLE Comments (status NUMERIC NOT NULL, "名前" DATETIME, id BIGINT DEFAULT 'it''s', "CHECK" NUMERIC check
  (typeof(body) = 'text'), "código" double precision COLLATE NOCASE, [body] TEXT, "Title" INTEGER GENERATED ALWAYS AS (status || '') STORED);
CREATE UNIQUE INDEX `Comments_idx0` ON Comments (Title);
CREATE TABLE users ("col-1" TEXT NOT NULL DEFAULT 1.5 COLLATE NOCASE,
	check ([col-1] != '')) STRICT;
CREATE INDEX users_idx0 ON [users] (`col-1`);
CREATE INDEX [users_idx1] ON `users` (lower("col-1"));
CREATE UNIQUE INDEX [users_idx2] ON "users" ("col-1" DESC);
CREATE TABLE "t1" (
  name double precision DEFAULT 1,
	"código" NUMERIC DEFAULT 0,
	"é" NUMERIC DEFAULT -1,
	"user_id" INTEGER DEFAULT NULL REFERENCES Comments (id),
	PRIMARY KEY (`name`, [código]),
	UNIQUE ([user_id], [é]),
	CHECK (name IS NOT NULL)
);
CREATE INDEX "t1_idx0" ON [t1] ([é] COLLATE NOCASE, [name]);
CREATE INDEX t1_idx1 ON t1 (user_id COLLATE NOCASE) WHERE "user_id" IS NOT NULL;
CREATE INDEX t1_idx2 ON t1 ("é" ASC, "código");
CREATE TABLE tags (
  body BLOB PRIMARY KEY DESC check (typeof(`body`) = 'text'), "status" BLOB CHECK
  ("key" IS NOT NULL), y ANY, "key" TEXT NOT NULL, CONSTRAINT fk3 FOREIGN KEY (`body`, "key") REFERENCES Comments (`CHECK`, "status")
) STRICT;
CREATE INDEX tags_idx0 ON "tags" ("y");
CREATE INDEX "tags_idx1" ON "tags" ("key" DESC) WHERE "key" IS NOT NULL;
CREATE TABLE posts ("名前" REAL PRIMARY KEY REFERENCES Comments ("CHECK") ON DELETE SET DEFAULT);
CREATE INDEX `posts_idx0` ON `posts` ([名前] COLLATE NOCASE) WHERE [名前] IS NOT NULL;
CREATE INDEX "posts_idx1" ON "posts" (lower(`名前`), "名前");
CREATE INDEX posts_idx2 ON "posts" (lower("名前"), `名前`);
CREATE TABLE a ("post_id" PRIMARY KEY NOT NULL CONSTRAINT ck CHECK  (y BETWEEN 0 AND 10),
  y BLOB NOT NULL,
  UNIQUE ("post_id", y),
  CHECK ("post_id"
    > 0)
);
CREATE INDEX "a_idx0" ON "a" (lower(post_id));
CREATE INDEX "a_idx1" ON "a" ([post_id]);
CREATE VIEW `v_Comments0` AS -- c
  SELECT Title, `名前`, id, status, "CHECK", body FROM "Comments";
CREATE VIEW v_t11 AS SELECT user_id, name FROM "t1";
CREATE VIEW v_Comments2 AS SELECT [CHECK], `body`, "id", "名前", Title FROM `Comments`;
CREATE TRIGGER trg_users AFTER INSERT ON users BEGIN SELECT 1; END;
