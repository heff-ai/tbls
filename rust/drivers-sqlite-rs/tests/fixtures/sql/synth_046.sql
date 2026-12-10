CREATE TABLE users ("código" DECIMAL(10, 2) NOT NULL DEFAULT '<&>' UNIQUE,
  "type" BIGINT NOT NULL,
  "z9" DATETIME NOT NULL,
  "name" BOOLEAN DEFAULT '日本' check /* c */ (typeof(updated) = 'text'),
  [from] varchar (255) DEFAULT X'00',
  updated CHECK (`updated` > 0));
CREATE TABLE `items` (
  "col-1" varchar (255) PRIMARY KEY DESC, length double precision CONSTRAINT ck CHECK	([Title] IN (1, 2, 3)), Title UNIQUE, updated VARCHAR(10) NOT NULL CONSTRAINT ck CHECK ((([col-1] + 1) * 2) > 0) REFERENCES [users] ("código"), user_id INTEGER NOT NULL DEFAULT '', CONSTRAINT fk1 FOREIGN KEY ("updated", "user_id") REFERENCES "users" (name, "código"));
CREATE TABLE docs (`código` REAL NOT NULL,
	"名前" BLOB COLLATE NOCASE,
	`é` VARCHAR(10) NOT NULL,
	"idx" TEXT DEFAULT 1 UNIQUE COLLATE NOCASE,
	"post_id" DECIMAL(10, 2) NOT NULL DEFAULT '<&>' Check ("idx" BETWEEN 0 AND 10),
	updated double precision COLLATE NOCASE REFERENCES users (name),
	Title INT NOT NULL REFERENCES "users" ("type") ON DELETE SET DEFAULT,
	check (Title IS NOT NULL)
);
CREATE INDEX "docs_idx0" ON [docs] (Title ASC, post_id);
CREATE VIEW v_docs0 AS
  SELECT updated, "名前", `post_id` FROM "docs";
CREATE TRIGGER trg_users AFTER INSERT ON users BEGIN SELECT 1; END;
