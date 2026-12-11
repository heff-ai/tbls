PRAGMA page_size=512;

CREATE VIRTUAL TABLE t1 USING fts5(a, tokenize=trigram);
CREATE VIRTUAL TABLE t2 USING fts5(a, tokenize=trigram);
CREATE VIRTUAL TABLE t3 USING fts5(a, tokenize=trigram);
CREATE VIRTUAL TABLE t4 USING fts5(a, tokenize='trigram case_sensitive 0 remove_diacritics 2');
PRAGMA writable_schema=ON;
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE t1 USING fts5(a, tokenize=''trigram case_sensitive'')' WHERE name = 't1';
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE t2 USING fts5(a, tokenize=''trigram case_sensitive 1 remove_diacritics 1'')' WHERE name = 't2';
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE t3 USING fts5(a, tokenize=''trigram foo 1'')' WHERE name = 't3';
