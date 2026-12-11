PRAGMA page_size=512;

CREATE VIRTUAL TABLE f3a USING fts3(title, body);
CREATE VIRTUAL TABLE f3b USING fts3(content TEXT, tokenize=porter);
CREATE VIRTUAL TABLE f3c USING fts3(x, tokenize=simple);
CREATE VIRTUAL TABLE f3d USING fts3;
CREATE VIRTUAL TABLE f3e USING fts3(a, b, tokenize=unicode61 "remove_diacritics=2" "tokenchars=-_");
