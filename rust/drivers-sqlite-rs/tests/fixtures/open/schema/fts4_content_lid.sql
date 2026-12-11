PRAGMA page_size=512;

CREATE TABLE docs (id INTEGER PRIMARY KEY, "my title" TEXT, LID INT, [b c] TEXT);
CREATE VIRTUAL TABLE f4l USING fts4(content=docs, languageid=lid);
CREATE VIRTUAL TABLE f4k USING fts4(content='docs', compress=zip, uncompress=unzip);
