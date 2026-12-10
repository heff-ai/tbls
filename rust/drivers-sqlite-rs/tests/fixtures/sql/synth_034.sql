CREATE TABLE `logs` (y CHARACTER(20) PRIMARY KEY UNIQUE, "col-1" BOOLEAN UNIQUE, `length` REAL GENERATED ALWAYS AS (y || '') STORED) WITHOUT ROWID;
CREATE INDEX logs_idx0 ON logs ("col-1");
CREATE TABLE a (
  [name] BLOB, `value` NUMERIC, "名前" BOOLEAN, PRIMARY KEY (`名前`, name), CONSTRAINT tck CHECK (("name" >= 0 AND "name" < 100))) WITHOUT ROWID;
CREATE INDEX "a_idx0" ON [a] (name, value);
CREATE INDEX `a_idx1` ON "a" ("名前");
CREATE INDEX "a_idx2" ON `a` (`名前` ASC, "value") WHERE [名前] IS NOT NULL;
CREATE TABLE [notes] ("Title" REAL NOT NULL,
  "a b" ANY NOT NULL REFERENCES logs (y),
  x BLOB NOT NULL Check (length("a b") > 2) REFERENCES "a" ("名前"),
  "idx" INTEGER NOT NULL UNIQUE REFERENCES logs (y),
  created ANY DEFAULT 1,
  CONSTRAINT tck CHECK (Title > 0)) STRICT;
CREATE INDEX `notes_idx0` ON notes (created COLLATE NOCASE);
