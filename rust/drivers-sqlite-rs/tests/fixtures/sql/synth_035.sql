CREATE TABLE logs ("id" INTEGER DEFAULT '' COLLATE NOCASE,
  `idx` BOOLEAN,
  x DECIMAL(10, 2) CONSTRAINT ck CHECK -- c
  ("col-1" BETWEEN 0 AND 10),
  "col-1" INTEGER,
  PRIMARY KEY ("id", "idx"),
  UNIQUE ("idx", id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX logs_idx0 ON "logs" (lower("x"));
CREATE UNIQUE INDEX `logs_idx1` ON logs (lower(x), x) WHERE "x" IS NOT NULL;
CREATE TABLE "hyphen-t" ("é" BOOLEAN CHECK (typeof("é") = 'text'), "from" BIGINT NOT NULL DEFAULT 'x', amount DATETIME CONSTRAINT ck CHECK ("é"
    > 0), updated DATETIME DEFAULT '<&>', "名前" INT DEFAULT X'00' REFERENCES "logs" ("x"), [key] DECIMAL(10, 2), `check_col` CHARACTER(20), UNIQUE ("é", `updated`), CONSTRAINT tck CHECK ([from] BETWEEN 0 AND 10), CONSTRAINT fk1 FOREIGN KEY (updated, "é") REFERENCES `logs` (id, "idx") ON UPDATE SET NULL);
CREATE INDEX "hyphen_t_idx0" ON "hyphen-t" ([amount] ASC);
CREATE TABLE `snake_case_t` (
  `post_id` CHARACTER(20) PRIMARY KEY,
	"Title" REAL NOT NULL UNIQUE,
	"é" BOOLEAN check	([é] > 0),
	CONSTRAINT tck CHECK ("é" > 0),
	CONSTRAINT fk2 FOREIGN KEY (Title, post_id) REFERENCES "logs" (`id`, "idx")
);
CREATE INDEX "snake_case_t_idx0" ON snake_case_t (Title) WHERE Title IS NOT NULL;
CREATE TABLE b (id VARCHAR(10) PRIMARY KEY DESC UNIQUE,
	"status" BOOLEAN NOT NULL UNIQUE,
	UNIQUE ("id", [status])
);
CREATE INDEX b_idx0 ON b (lower(id));
