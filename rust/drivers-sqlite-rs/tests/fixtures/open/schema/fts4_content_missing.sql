PRAGMA page_size=512;

CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT);
CREATE VIRTUAL TABLE f4m USING fts4(content="docs");
PRAGMA writable_schema=ON;
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE f4m USING fts4(content="nodocs")' WHERE name = 'f4m';
