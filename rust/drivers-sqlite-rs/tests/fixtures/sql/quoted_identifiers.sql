CREATE TABLE "my table" (
  "my id" INTEGER PRIMARY KEY,
  [bracket col] TEXT,
  `backtick col` TEXT DEFAULT 'x',
  'single col' INT NOT NULL DEFAULT 0
);
CREATE TABLE [Bracket Table] (id INTEGER PRIMARY KEY, "a""b" TEXT UNIQUE);
CREATE TABLE "with(paren)" (id INTEGER PRIMARY KEY, "c,d" TEXT);
CREATE INDEX "idx ""quoted""" ON "my table" ("bracket col");
CREATE INDEX [idx bracket] ON [Bracket Table] ("a""b" DESC);
CREATE TABLE "Mixed_Case" (Id INTEGER PRIMARY KEY, Name TEXT COLLATE NOCASE);
CREATE VIEW "my view" AS SELECT "my id", [bracket col] FROM "my table";
