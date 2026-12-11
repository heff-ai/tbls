CREATE VIRTUAL TABLE t USING fts4(a);
PRAGMA writable_schema=ON;
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE t USING fts4(docid)' WHERE name = 't';
