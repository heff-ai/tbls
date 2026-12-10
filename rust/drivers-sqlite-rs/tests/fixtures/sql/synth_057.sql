CREATE TABLE notes ("updated" CHARACTER(20) PRIMARY KEY,
  data NUMERIC NOT NULL DEFAULT 'x',
  [z9] CHARACTER(20) DEFAULT '日本' CHECK (updated IS NOT NULL),
  "a b" INTEGER NOT NULL DEFAULT 'x',
  e DATETIME DEFAULT TRUE COLLATE NOCASE,
  value varchar (255) NOT NULL DEFAULT (1 + 2) UNIQUE,
  id TEXT
);
CREATE INDEX notes_idx0 ON [notes] ([a b]);
CREATE INDEX notes_idx1 ON notes ([z9] DESC);
CREATE TABLE "a" (id BLOB PRIMARY KEY, "from" DATETIME NOT NULL, [check_col] BIGINT DEFAULT (datetime('now')) REFERENCES "notes" ON DELETE CASCADE, amount CHARACTER(20) NOT NULL, FOREIGN KEY (id) REFERENCES notes
);
CREATE INDEX "a_idx0" ON a (check_col) WHERE [check_col] IS NOT NULL;
CREATE INDEX [a_idx1] ON "a" (lower("from"), "from");
CREATE INDEX "a_idx2" ON a ("from" DESC, id);
CREATE TABLE docs (y,
	"from" BOOLEAN Check /* c */ (abs("from") < 5) REFERENCES a (id),
	check ((("from" + 1) * 2) > 0));
