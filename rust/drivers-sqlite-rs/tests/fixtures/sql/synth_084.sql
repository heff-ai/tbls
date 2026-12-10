-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE [users] (
  "status" REAL,
  "Order" REAL UNIQUE,
  PRIMARY KEY ("Order", "status"),
  UNIQUE ("status", "Order"));
CREATE INDEX users_idx0 ON users (lower(status));
CREATE INDEX users_idx1 ON users (status);
CREATE TABLE snake_case_t ("é" BLOB PRIMARY KEY NOT NULL,
  "col-1" NUMERIC UNIQUE,
  UNIQUE ("é", [col-1])) WITHOUT ROWID;
CREATE INDEX snake_case_t_idx0 ON [snake_case_t] ("é");
CREATE UNIQUE INDEX snake_case_t_idx1 ON "snake_case_t" ("é");
CREATE INDEX "snake_case_t_idx2" ON snake_case_t ("col-1" DESC, `é`);
CREATE TABLE `t1` (
  id BOOLEAN NOT NULL, "updated" VARCHAR(10), "a b" REFERENCES [users] ("Order"), user_id VARCHAR(10) DEFAULT X'00' REFERENCES "users" (status), [type] INTEGER NOT NULL, "key" BOOLEAN REFERENCES `snake_case_t` ([col-1]), PRIMARY KEY ("key", "user_id"), CONSTRAINT fk2 FOREIGN KEY ("type", user_id) REFERENCES "snake_case_t" ("col-1", `é`)
);
CREATE INDEX `t1_idx0` ON t1 ("a b") WHERE `a b` IS NOT NULL;
CREATE INDEX t1_idx1 ON t1 (lower([user_id]));
CREATE TABLE t2 (amount BLOB NOT NULL DEFAULT (1 + 2) UNIQUE REFERENCES t1 ("a b"),
	"value" TEXT UNIQUE,
	"名前" NOT NULL DEFAULT 'x',
	FOREIGN KEY ("amount", value) REFERENCES `users`
);
CREATE INDEX "t2_idx0" ON t2 (amount ASC);
CREATE INDEX t2_idx1 ON "t2" ([名前]);
CREATE TABLE "posts" (
  "a b" INT NOT NULL,
  `length` CHARACTER(20) NOT NULL DEFAULT 1 REFERENCES "t2" ("名前"),
  post_id INTEGER NOT NULL DEFAULT -1,
  "key" INTEGER DEFAULT 'it''s',
  [status] VARCHAR(10) NOT NULL DEFAULT 'it''s' REFERENCES t1 ("type") ON DELETE NO ACTION,
  "CHECK" CHARACTER(20),
  PRIMARY KEY ("status", "CHECK"),
  UNIQUE (length, [status])
);
CREATE INDEX `posts_idx0` ON posts ("key" ASC, "CHECK") WHERE "key" IS NOT NULL;
CREATE INDEX posts_idx1 ON "posts" ("CHECK");
CREATE UNIQUE INDEX "posts_idx2" ON posts ([key] DESC) WHERE [key] IS NOT NULL;
CREATE TABLE tags ("user_id" REAL PRIMARY KEY UNIQUE,
  "é" varchar (255) COLLATE NOCASE,
  CHECK ("user_id" != ''));
CREATE INDEX tags_idx0 ON [tags] ("é" ASC, "user_id") WHERE [é] IS NOT NULL;
CREATE VIEW [v_users0] AS	SELECT t.status AS c0, u.`id` AS c1 FROM users AS t LEFT JOIN `t1` AS u ON 1 = 1;
CREATE VIEW `v_t11` AS SELECT "a b", "key", "type", user_id FROM [t1];
CREATE VIEW "v_t12" AS WITH w AS (SELECT "id" AS k FROM t1) SELECT k FROM w;
