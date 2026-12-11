PRAGMA page_size=512;

CREATE VIRTUAL TABLE u1 USING fts4(a, tokenize=unicode61 "separators=xyz" "tokenchars=.");
CREATE VIRTUAL TABLE u2 USING fts4(a, tokenize=unicode61);
PRAGMA writable_schema=ON;
UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE u2 USING fts4(a, tokenize=unicode61 "remove_diacritics=3")' WHERE name = 'u2';
