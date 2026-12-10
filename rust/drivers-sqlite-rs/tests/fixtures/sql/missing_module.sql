-- a virtual table whose module this build lacks (dbstat is off in the Go build)
CREATE TABLE ok (id INTEGER PRIMARY KEY);
PRAGMA writable_schema = ON;
INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql)
  VALUES ('table', 'stats', 'stats', 0, 'CREATE VIRTUAL TABLE stats USING dbstat');
PRAGMA writable_schema = OFF;
