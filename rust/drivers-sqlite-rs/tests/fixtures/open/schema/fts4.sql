PRAGMA page_size=512;

CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
CREATE VIRTUAL TABLE f4a USING fts4(title, body, matchinfo=fts3);
CREATE VIRTUAL TABLE f4b USING fts4(content="docs", title, body);
CREATE VIRTUAL TABLE f4c USING fts4(content="", a, b);
CREATE VIRTUAL TABLE f4d USING fts4(a, b, notindexed=b, prefix="2,4", order=desc);
CREATE VIRTUAL TABLE f4e USING fts4(a, languageid="lid");
CREATE VIRTUAL TABLE f4f USING fts4(a, b, tokenize=unicode61);
CREATE VIRTUAL TABLE f4aux USING fts4aux(f4a);
CREATE VIRTUAL TABLE f4tok USING fts3tokenize;
