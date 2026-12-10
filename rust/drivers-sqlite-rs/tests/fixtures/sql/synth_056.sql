CREATE TABLE posts (length TEXT NOT NULL,
  x BOOLEAN,
  "é" DATETIME DEFAULT TRUE UNIQUE,
  PRIMARY KEY (length, "é")
) WITHOUT ROWID;
CREATE INDEX posts_idx0 ON posts (lower(`é`)) WHERE [é] IS NOT NULL;
CREATE VIEW "v_posts0" AS -- c
  SELECT x FROM posts;
CREATE VIEW v_posts1 AS
  SELECT [x], "é" FROM posts;
CREATE VIEW v_posts2 AS -- c
  SELECT "x" FROM posts;
