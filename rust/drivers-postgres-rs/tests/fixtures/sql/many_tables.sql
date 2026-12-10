-- 300 tables in a chain of foreign keys, 30 views over them.
DO $$
BEGIN
  CREATE TABLE t_000 (id integer PRIMARY KEY);
  FOR i IN 1..299 LOOP
    EXECUTE format('CREATE TABLE t_%s (id integer PRIMARY KEY, prev_id integer REFERENCES t_%s (id), v text)', lpad(i::text, 3, '0'), lpad((i - 1)::text, 3, '0'));
  END LOOP;
  FOR i IN 1..30 LOOP
    EXECUTE format('CREATE VIEW v_%s AS SELECT a.id, b.v FROM t_%s a JOIN t_%s b ON a.id = b.prev_id', i, lpad(i::text, 3, '0'), lpad((i + 1)::text, 3, '0'));
  END LOOP;
END;
$$;
