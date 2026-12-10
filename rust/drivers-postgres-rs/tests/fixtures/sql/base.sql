-- Edge cases every server version accepts (9.5, 15, 18).
CREATE SCHEMA "Sales Dept";
CREATE SCHEMA ünïcode;
CREATE SCHEMA empty_schema;

CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');
CREATE TYPE "Sales Dept"."odd enum" AS ENUM ('a,b', 'with "quote"', 'back\slash', 'NULL', '', ' sp ', '日本語', '😀');
CREATE DOMAIN positive_int AS integer NOT NULL CHECK (VALUE > 0);
CREATE DOMAIN nullable_text AS text;
CREATE DOMAIN short_vc AS varchar(10);

CREATE TABLE users (
  id serial PRIMARY KEY,
  username varchar(50) UNIQUE NOT NULL CHECK (char_length(username) > 2),
  email character varying(355),
  nick varchar,
  tags varchar(20)[],
  plain_tags text[],
  mood mood DEFAULT 'ok',
  score positive_int,
  note nullable_text,
  code short_vc,
  created date DEFAULT '2020-02-29',
  created_at timestamp DEFAULT '2020-01-02 03:04:05.678',
  created_tz timestamptz DEFAULT '2020-01-02 03:04:05+09',
  t_time time DEFAULT '12:34:56',
  t_timetz timetz DEFAULT '12:34:56+05:30',
  ival interval DEFAULT '1 day 02:03:04',
  f8 double precision DEFAULT 0.1,
  f4 real DEFAULT 1.1,
  n numeric(10, 3) DEFAULT 3.14159,
  big bigint DEFAULT 9223372036854775807,
  b bytea DEFAULT '\xdeadbeef',
  flag boolean DEFAULT true,
  j json DEFAULT '{"a": [1, 2]}',
  jb jsonb DEFAULT '{"b": null}',
  u uuid DEFAULT '00000000-0000-0000-0000-000000000000',
  ip inet DEFAULT '192.168.0.1/24',
  money_col money DEFAULT 12.34,
  bits bit(4) DEFAULT B'1010',
  vbits bit varying(8),
  pt point,
  ch char(3) DEFAULT 'ab',
  "char" "char" DEFAULT 'x',
  nm name,
  ts tsvector,
  r int4range,
  arr2 integer[][],
  "Mixed Case" text DEFAULT 'it''s',
  "with space" text,
  "quote""d" text,
  dropped_soon text,
  ü text DEFAULT 'ü😀'
);
ALTER TABLE users DROP COLUMN dropped_soon;
COMMENT ON TABLE users IS 'Users table
with a newline and emoji 😀';
COMMENT ON COLUMN users.email IS 'ex. user@example.com';
COMMENT ON COLUMN users."quote""d" IS 'tab	inside';
COMMENT ON CONSTRAINT users_username_check ON users IS 'constraint comment';
COMMENT ON INDEX users_username_key IS 'index comment';

CREATE TABLE "Sales Dept"."Order Items" (
  "Order ID" integer NOT NULL,
  "Line" integer NOT NULL,
  user_id integer NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  qty integer CHECK (qty > 0) CHECK (qty < 1000),
  PRIMARY KEY ("Order ID", "Line")
);
COMMENT ON TABLE "Sales Dept"."Order Items" IS '';
COMMENT ON COLUMN "Sales Dept"."Order Items"."Line" IS 'line number';

CREATE TABLE ünïcode.täble (
  ïd integer PRIMARY KEY,
  "Order ID" integer,
  "Line" integer,
  UNIQUE ("Order ID", "Line")
);
ALTER TABLE "Sales Dept"."Order Items" ADD CONSTRAINT "Items → täble" FOREIGN KEY ("Order ID", "Line") REFERENCES ünïcode.täble ("Order ID", "Line") MATCH FULL ON UPDATE CASCADE;
CREATE SCHEMA "MiXed";
CREATE TABLE "MiXed"."Parent" ("ID" integer PRIMARY KEY);
CREATE TABLE "MiXed".kid (parent_id integer REFERENCES "MiXed"."Parent" ("ID"), u_id integer REFERENCES public.users (id));

CREATE TABLE posts (
  id bigserial,
  user_id integer NOT NULL,
  title text NOT NULL DEFAULT 'Untitled',
  body text,
  parent_id bigint,
  CONSTRAINT posts_pk PRIMARY KEY (id),
  CONSTRAINT posts_user_fk FOREIGN KEY (user_id) REFERENCES users (id) DEFERRABLE INITIALLY DEFERRED,
  CONSTRAINT posts_parent_fk FOREIGN KEY (parent_id) REFERENCES posts (id),
  CONSTRAINT posts_title_unique UNIQUE (user_id, title)
);
CREATE INDEX posts_lower_title_idx ON posts (lower(title));
CREATE INDEX posts_partial_idx ON posts (user_id) WHERE body IS NOT NULL;
CREATE INDEX posts_multi_idx ON posts (title DESC, user_id NULLS FIRST, body);
CREATE INDEX posts_expr_mixed_idx ON posts (user_id, (title || body));
CREATE UNIQUE INDEX "posts Quoted Idx" ON posts USING btree (id, user_id);
CREATE INDEX posts_hash_idx ON posts USING hash (title);
CREATE INDEX posts_gin_idx ON posts USING gin (to_tsvector('english', body));

CREATE TABLE reservations (
  id serial PRIMARY KEY,
  room integer,
  during tsrange,
  EXCLUDE USING gist (during WITH &&)
);

CREATE TABLE empty_table ();
CREATE TABLE empty_schema.only_id (id integer);

CREATE TABLE parent_tbl (id integer PRIMARY KEY, v text);
CREATE TABLE child_tbl (extra text) INHERITS (parent_tbl);
CREATE UNLOGGED TABLE unlogged_tbl (id integer);

CREATE TABLE self_ref (
  id integer PRIMARY KEY,
  a integer,
  b integer,
  UNIQUE (a, b),
  FOREIGN KEY (b, a) REFERENCES self_ref (a, b)
);

CREATE FUNCTION update_updated() RETURNS trigger AS $$
BEGIN
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
COMMENT ON FUNCTION update_updated() IS 'function comment';

CREATE TRIGGER z_trigger BEFORE UPDATE ON posts FOR EACH ROW EXECUTE PROCEDURE update_updated();
CREATE TRIGGER a_trigger AFTER INSERT OR DELETE ON posts FOR EACH STATEMENT EXECUTE PROCEDURE update_updated();
CREATE TRIGGER cond_trigger BEFORE UPDATE OF title ON posts FOR EACH ROW WHEN (OLD.title IS DISTINCT FROM NEW.title) EXECUTE PROCEDURE update_updated();
COMMENT ON TRIGGER z_trigger ON posts IS 'trigger comment
two lines';
CREATE CONSTRAINT TRIGGER ctrig AFTER INSERT ON users DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE PROCEDURE update_updated();

CREATE FUNCTION add(a integer, b integer DEFAULT 1) RETURNS integer AS 'SELECT a + b' LANGUAGE sql IMMUTABLE;
CREATE FUNCTION "Sales Dept"."Weird Fn"(INOUT note text, VARIADIC xs text[], OUT total integer) AS $$ BEGIN total := 1; END; $$ LANGUAGE plpgsql;
CREATE FUNCTION set_ret() RETURNS SETOF users AS 'SELECT * FROM users' LANGUAGE sql;
CREATE FUNCTION table_ret(x int) RETURNS TABLE (a int, b text) AS 'SELECT 1, ''x''::text' LANGUAGE sql;
CREATE FUNCTION void_fn() RETURNS void AS '' LANGUAGE sql;
CREATE AGGREGATE my_sum(integer) (SFUNC = int4pl, STYPE = integer);
CREATE FUNCTION overloaded(integer) RETURNS integer AS 'SELECT 1' LANGUAGE sql;
CREATE FUNCTION overloaded(text) RETURNS integer AS 'SELECT 2' LANGUAGE sql;

CREATE VIEW post_view AS SELECT p.id, p.title, u.username FROM posts p JOIN users u ON u.id = p.user_id;
CREATE VIEW view_of_view AS SELECT * FROM post_view WHERE id > 10;
CREATE VIEW "Sales Dept"."Order View" AS SELECT oi."Order ID", t.ïd FROM "Sales Dept"."Order Items" oi LEFT JOIN ünïcode.täble t USING ("Order ID");
CREATE VIEW const_view AS SELECT 1 AS one, 'a'::text AS a, now() AS t;
CREATE VIEW cte_view AS WITH x AS (SELECT id FROM users) SELECT * FROM x;
CREATE MATERIALIZED VIEW post_mv AS SELECT user_id, count(*) AS n FROM posts GROUP BY user_id WITH NO DATA;
CREATE INDEX post_mv_idx ON post_mv (user_id);
COMMENT ON VIEW post_view IS 'view comment';
COMMENT ON MATERIALIZED VIEW post_mv IS 'mv comment';

CREATE SEQUENCE standalone_seq;
