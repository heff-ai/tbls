CREATE TABLE Comments ("名前" PRIMARY KEY NOT NULL,
	user_id INT GENERATED ALWAYS AS ("名前" || '') VIRTUAL
) WITHOUT ROWID;
CREATE INDEX Comments_idx0 ON Comments (user_id);
CREATE INDEX [Comments_idx1] ON Comments ("名前");
CREATE VIEW `v_Comments0` AS -- c
  SELECT user_id, "名前" FROM "Comments";
CREATE VIEW v_Comments1 AS	SELECT [名前], "user_id" FROM "Comments";
