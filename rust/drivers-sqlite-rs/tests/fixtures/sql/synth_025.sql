CREATE TABLE notes (
  status DECIMAL(10, 2) PRIMARY KEY UNIQUE CHECK	([status]
    > 0),
	"ü" DATETIME,
	"a b" BLOB DEFAULT TRUE,
	user_id DATETIME DEFAULT 'it''s' CONSTRAINT ck CHECK (status IN (1, 2, 3)),
	"type" CHARACTER(20) NOT NULL DEFAULT (1 + 2),
	"col-1" BOOLEAN,
	data BOOLEAN check  ("col-1" != ''));
CREATE TABLE logs (id ANY NOT NULL, created BLOB NOT NULL, "名前" ANY DEFAULT 'x', "e" TEXT, Title INT, "col-1" ANY DEFAULT 0, x REAL NOT NULL, PRIMARY KEY ("e", "col-1")) STRICT;
CREATE VIRTUAL TABLE fts_4 USING fts3(a, b);
