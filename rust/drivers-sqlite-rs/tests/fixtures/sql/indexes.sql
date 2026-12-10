CREATE TABLE items (
  id INTEGER PRIMARY KEY,
  sku TEXT NOT NULL UNIQUE,
  name TEXT,
  price REAL,
  deleted INTEGER DEFAULT 0,
  UNIQUE (name, price)
);
CREATE INDEX items_partial ON items (name) WHERE deleted = 0;
CREATE INDEX items_expr ON items (lower(name));
CREATE INDEX items_mixed ON items (lower(name), price DESC, id);
CREATE UNIQUE INDEX items_sku_ci ON items (sku COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS
  items_multiline
  ON items (
    price,
    name
  );
CREATE TABLE pk_desc (id INTEGER PRIMARY KEY DESC, v TEXT);
CREATE TABLE composite_pk (a INT, b INT, c TEXT, PRIMARY KEY (a, b));
CREATE TABLE pk_text (code TEXT PRIMARY KEY, label TEXT UNIQUE);
CREATE TABLE no_pk (a INT, b INT);
