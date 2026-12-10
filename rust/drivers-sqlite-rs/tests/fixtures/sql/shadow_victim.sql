-- analyzed after fts.sql in the same process: docs_fts5_data etc. stay in Go's
-- package-level shadowTables list, so these plain tables vanish.
CREATE TABLE docs_fts5_data (id INTEGER PRIMARY KEY);
CREATE TABLE old_fts_segdir (id INTEGER PRIMARY KEY);
CREATE TABLE keep_me (id INTEGER PRIMARY KEY, x INT REFERENCES docs_fts5_config (id));
