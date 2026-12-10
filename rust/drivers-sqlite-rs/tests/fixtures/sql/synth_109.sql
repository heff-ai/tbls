CREATE TABLE "logs" (
  user_id REAL PRIMARY KEY DESC CHECK (user_id
    > 0),
	"ü",
	amount BIGINT DEFAULT TRUE,
	"a b" BIGINT DEFAULT NULL UNIQUE);
CREATE VIEW [v_logs0] AS
  SELECT "amount", "ü", "a b", user_id FROM logs;
CREATE VIEW "v_logs1" AS SELECT [a b] FROM logs;
CREATE VIEW v_logs2 AS	SELECT "ü", "user_id", `amount`, "a b" FROM "logs";
