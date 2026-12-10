CREATE TABLE [users] (e BLOB DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX `users_idx0` ON `users` (e) WHERE e IS NOT NULL;
CREATE TABLE "Ünï" (
  status DECIMAL(10, 2),
	[idx] CHARACTER(20) NOT NULL,
	updated NUMERIC,
	amount CHARACTER(20) COLLATE NOCASE,
	PRIMARY KEY ("idx", "updated")
);
CREATE VIEW "v_Ünï0" AS SELECT status, "idx", updated FROM "Ünï";
CREATE VIEW "v_Ünï1" AS	SELECT t.status AS c0, u.e AS c1 FROM [Ünï] AS t  LEFT JOIN users AS u ON 1 = 1;
