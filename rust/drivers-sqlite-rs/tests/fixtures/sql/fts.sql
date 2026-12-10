CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
CREATE VIRTUAL TABLE docs_fts5 USING fts5(title, body, content='docs', content_rowid='id');
CREATE VIRTUAL TABLE contentless USING fts5(a, b, content='');
CREATE VIRTUAL TABLE upper_fts USING FTS5(x);
CREATE VIRTUAL TABLE spaced_fts using
   fts4(y, z);
CREATE VIRTUAL TABLE old_fts USING fts3(w);
CREATE VIRTUAL TABLE vocab USING fts5vocab('docs_fts5', 'row');
CREATE VIRTUAL TABLE geo USING rtree(id, minx, maxx, miny, maxy);
CREATE VIRTUAL TABLE geo2 USING rtree_i32(id, a, b, +aux TEXT);
CREATE VIEW fts_lookalike AS SELECT 'USING fts5' AS t;
CREATE TRIGGER docs_ai AFTER INSERT ON docs BEGIN
  INSERT INTO docs_fts5 (rowid, title, body) VALUES (new.id, new.title, new.body);
END;
INSERT INTO docs (title, body) VALUES ('a', 'b');
