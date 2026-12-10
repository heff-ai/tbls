CREATE TABLE checks (
  id INTEGER PRIMARY KEY,
  qty INTEGER CHECK (qty >= 0),
  price REAL check(price > 0 AND price < (1000 * (2 + 3))),
  name TEXT CHECK(length(name) > 0) CHECK (name <> 'x'),
  length INTEGER CHECK(length > 0 AND length(name) < length),
  status TEXT CONSTRAINT status_ck CHECK (status IN ('a', 'b', 'c')),
  mixed TEXT Check (mixed != ''),
  tabbed	TEXT	CHECK	(	tabbed	!=	'x'	),
  multi TEXT CHECK (multi
    IS NOT NULL
      AND multi != 'y'),
  note TEXT DEFAULT 'a CHECK (b) c',
  unbalanced TEXT CHECK ((unbalanced > ')')),
  CHECK (qty < 100),
  CONSTRAINT table_ck CHECK (qty + 1 > 0 AND price IS NOT NULL)
);
CREATE TABLE checks2 (a INT, b INT, CHECK(a<b), CHECK( a ) );
CREATE TABLE checksub (x TEXT, xy TEXT, CHECK (xy LIKE x || '%'));
CREATE TABLE "__SEP__t" (id INTEGER PRIMARY KEY, "__SP__" TEXT CHECK ("__SP__" <> '__SEP__'));
