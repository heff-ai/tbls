CREATE TABLE gen (
  id INTEGER PRIMARY KEY,
  a INTEGER NOT NULL,
  b INTEGER,
  sum_ab INTEGER GENERATED ALWAYS AS (a + b) VIRTUAL,
  prod_ab INTEGER GENERATED ALWAYS AS (a * b) STORED,
  label TEXT AS ('n=' || a),
  c TEXT DEFAULT 'tail'
);
CREATE INDEX gen_sum ON gen (sum_ab);
CREATE VIEW gen_view AS SELECT id, sum_ab, prod_ab FROM gen;
