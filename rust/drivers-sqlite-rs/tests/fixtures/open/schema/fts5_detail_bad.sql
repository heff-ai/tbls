PRAGMA page_size=512;

CREATE VIRTUAL TABLE f5x USING fts5(a, detail=full);
CREATE VIRTUAL TABLE f5y USING fts5(a, detail=none);
CREATE VIRTUAL TABLE f5z USING fts5(a, detail=columns);
PRAGMA writable_schema=ON;
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE f5x USING fts5(a, detail=)' WHERE name = 'f5x';
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE f5y USING fts5(a, detail=nonex)' WHERE name = 'f5y';
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE f5z USING fts5(a, detail=x)' WHERE name = 'f5z';
