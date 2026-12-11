CREATE VIRTUAL TABLE t USING rtree(id, x1, x2);
PRAGMA writable_schema=ON;
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE t USING rtree(id, a, A)' WHERE name = 't';
