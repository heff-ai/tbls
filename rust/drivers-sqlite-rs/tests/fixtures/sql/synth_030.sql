CREATE TABLE "Ünï" (`id` BOOLEAN PRIMARY KEY UNIQUE,
	"a b" DECIMAL(10, 2) DEFAULT (1 + 2) Check
  (length(`type`) > 2),
	"type" DATETIME NOT NULL DEFAULT -1 UNIQUE);
CREATE TABLE [t2] (
  id PRIMARY KEY
);
CREATE INDEX "t2_idx0" ON t2 (id);
CREATE UNIQUE INDEX t2_idx1 ON t2 ("id" ASC);
CREATE INDEX t2_idx2 ON t2 ([id] COLLATE NOCASE);
CREATE VIEW "v_Ünï0" AS	SELECT t.`id` AS c0, u.id AS c1 FROM [Ünï] AS t LEFT JOIN t2 AS u ON 1 = 1;
CREATE VIEW `v_t21` AS /* c */ SELECT t.id AS c0, u.`id` AS c1 FROM t2 AS t	LEFT JOIN [Ünï] AS u ON 1 = 1;
