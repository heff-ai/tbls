CREATE TABLE notes (
  length TEXT COLLATE NOCASE, "idx" BLOB DEFAULT '' Check /* c */ ("idx" != '') COLLATE NOCASE
) STRICT;
CREATE VIEW v_notes0 AS SELECT length FROM notes;
CREATE VIEW [v_notes1] AS SELECT `length`, [idx] FROM notes;
CREATE VIRTUAL TABLE "fts_0" USING fts5(a, b);
