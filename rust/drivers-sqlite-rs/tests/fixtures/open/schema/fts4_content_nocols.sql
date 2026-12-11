PRAGMA page_size=512;

CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT, extra AS (title || body));
CREATE VIRTUAL TABLE f4x USING fts4(content="docs");
CREATE VIRTUAL TABLE f4y USING fts4(content=docs);
