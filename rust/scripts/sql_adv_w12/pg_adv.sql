CREATE SCHEMA "Odd Schema";
CREATE SCHEMA s2;
COMMENT ON SCHEMA s2 IS 'second | schema';
CREATE TYPE mood AS ENUM ('sad', 'ok', 'hap''py', 'a|b', 'ünï');
CREATE DOMAIN posint AS integer CHECK (VALUE > 0);
CREATE TYPE pair AS (a int, b text);
CREATE TABLE parent (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code text NOT NULL UNIQUE,
  m mood DEFAULT 'ok',
  p pair,
  n posint,
  arr int[][],
  r int4range,
  total numeric(10,2) GENERATED ALWAYS AS (n * 2) STORED,
  "Weird ""Col""" text COLLATE "C",
  CONSTRAINT chk_code CHECK (code <> '') NOT VALID
);
COMMENT ON TABLE parent IS E'Parent table\nwith newline | pipe and `code`';
COMMENT ON COLUMN parent.code IS E'line1\nline2';
CREATE TABLE child (
  id serial,
  parent_code text REFERENCES parent(code) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  a int, b int,
  PRIMARY KEY (id),
  UNIQUE (a, b)
);
CREATE TABLE grandchild (
  a int, b int,
  FOREIGN KEY (a, b) REFERENCES child (a, b) MATCH FULL ON UPDATE SET NULL
);
CREATE TABLE "Odd Schema"."Táble With Spaces" (
  "ID" int PRIMARY KEY,
  parent_id bigint REFERENCES public.parent(id)
);
CREATE TABLE s2.measure (city_id int NOT NULL, logdate date NOT NULL, peak int) PARTITION BY RANGE (logdate);
CREATE TABLE s2.measure_2024 PARTITION OF s2.measure FOR VALUES FROM ('2024-01-01') TO ('2025-01-01') PARTITION BY LIST (city_id);
CREATE TABLE s2.measure_2024_c1 PARTITION OF s2.measure_2024 FOR VALUES IN (1);
CREATE TABLE s2.base (id int, note text);
CREATE TABLE s2.derived (extra int) INHERITS (s2.base);
CREATE UNLOGGED TABLE s2.ul (x int);
CREATE INDEX idx_partial ON parent (code) WHERE n > 10;
CREATE INDEX idx_expr ON parent (lower(code));
CREATE INDEX idx_incl ON child (a) INCLUDE (b);
CREATE INDEX idx_brin ON s2.base USING brin (id);
CREATE INDEX idx_hash ON s2.base USING hash (note);
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE TABLE s2.booking (room int, during tsrange, EXCLUDE USING gist (room WITH =, during WITH &&));
CREATE VIEW v1 AS SELECT p.id, c.a FROM parent p JOIN child c ON c.parent_code = p.code;
CREATE VIEW v2 AS SELECT * FROM v1 WHERE a > 1 WITH LOCAL CHECK OPTION;
CREATE MATERIALIZED VIEW mv1 AS SELECT count(*) AS n FROM parent;
COMMENT ON MATERIALIZED VIEW mv1 IS 'mat view';
CREATE FUNCTION f_over(a int) RETURNS int LANGUAGE sql AS 'SELECT a';
CREATE FUNCTION f_over(a text, b int DEFAULT 1) RETURNS SETOF text LANGUAGE sql AS 'SELECT a';
CREATE PROCEDURE proc1(INOUT x int) LANGUAGE plpgsql AS $$ BEGIN x := x + 1; END $$;
CREATE FUNCTION trg_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
CREATE TRIGGER trg1 BEFORE INSERT OR UPDATE OF code ON parent FOR EACH ROW WHEN (NEW.n IS NOT NULL) EXECUTE FUNCTION trg_fn();
COMMENT ON TRIGGER trg1 ON parent IS 'trigger comment';
ALTER TABLE parent ENABLE ROW LEVEL SECURITY;
CREATE POLICY pol1 ON parent USING (n > 0);
CREATE SEQUENCE s2.seq1;
CREATE TABLE s2.uses_seq (id int DEFAULT nextval('s2.seq1'), ts timestamptz DEFAULT now(), j jsonb DEFAULT '{"a":1}');
CREATE TABLE aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa (bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb int);
CREATE TABLE "dot.table" ("dot.col" int);
CREATE TABLE emptycols ();
