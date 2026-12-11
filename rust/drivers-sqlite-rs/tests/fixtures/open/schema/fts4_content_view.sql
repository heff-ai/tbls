PRAGMA page_size=512;

CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
CREATE VIEW dv AS SELECT title AS t, body FROM docs;
CREATE VIRTUAL TABLE f4z USING fts4(content="dv");
