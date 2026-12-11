CREATE VIRTUAL TABLE t USING fts5(a);
PRAGMA writable_schema=ON;
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE t USING fts5(a, A)' WHERE name = 't';
