CREATE TABLE logs (
  data REAL DEFAULT 'x', id REAL, "ü" ANY DEFAULT NULL, PRIMARY KEY (data, id), check (abs("ü") < 5)) STRICT;
CREATE INDEX logs_idx0 ON logs ("ü" DESC);
CREATE INDEX logs_idx1 ON logs (`ü` DESC, id);
CREATE TABLE `a` ("é" varchar (255) NOT NULL CHECK	("é" != '') COLLATE NOCASE, id BOOLEAN Check ([idx] != ''), `idx` REAL NOT NULL DEFAULT CURRENT_TIMESTAMP, y NUMERIC GENERATED ALWAYS AS ("é" || '') VIRTUAL, "名前" DEFAULT (1 + 2), "x" DATETIME NOT NULL DEFAULT '' CHECK
  ([id] IS NOT NULL), "col-1" TEXT DEFAULT (datetime('now')), UNIQUE ([y], id), CONSTRAINT tck CHECK ("idx" LIKE '%(%'), CONSTRAINT fk1 FOREIGN KEY ("col-1", `y`) REFERENCES logs ("id", data)
);
CREATE INDEX a_idx0 ON a ([名前] DESC);
CREATE TABLE t2 (
  `名前` BOOLEAN DEFAULT 1.5,
  check ("名前" IS NOT NULL)
);
CREATE INDEX "t2_idx0" ON "t2" ("名前") WHERE "名前" IS NOT NULL;
CREATE INDEX "t2_idx1" ON t2 (`名前`) WHERE "名前" IS NOT NULL;
CREATE TRIGGER trg_t2 AFTER INSERT ON t2 BEGIN SELECT 1; END;
