CREATE TABLE docs (x DATETIME PRIMARY KEY, "é" CHARACTER(20) DEFAULT -1 UNIQUE, "idx" DECIMAL(10, 2) GENERATED ALWAYS AS ([x] || '') STORED, created INTEGER DEFAULT '日本' CHECK -- c
  (((`x` + 1) * 2) > 0), "from" UNIQUE CONSTRAINT ck CHECK ("idx" LIKE '%(%'), amount INT, "value" NUMERIC, CONSTRAINT tck CHECK (abs([created]) < 5));
CREATE INDEX "docs_idx0" ON docs (created DESC);
CREATE INDEX docs_idx1 ON `docs` (lower([from]), "from");
