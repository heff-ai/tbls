CREATE TABLE [tags] ("idx" DATETIME NOT NULL,
  post_id DATETIME,
  "col-1" BLOB NOT NULL UNIQUE,
  UNIQUE ("col-1", [post_id]));
CREATE INDEX "tags_idx0" ON tags (lower("col-1"));
CREATE VIEW [v_tags0] AS
  SELECT post_id, "col-1" FROM "tags";
CREATE TRIGGER trg_tags AFTER INSERT ON tags BEGIN SELECT 1; END;
