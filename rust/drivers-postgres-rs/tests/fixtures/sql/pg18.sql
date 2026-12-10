-- PostgreSQL 18: temporal keys, NOT NULL constraints with names, NOT ENFORCED.
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE TABLE products (
  id integer,
  valid_at daterange,
  name text NOT NULL,
  CONSTRAINT products_pk PRIMARY KEY (id, valid_at WITHOUT OVERLAPS)
);
CREATE TABLE variants (
  id integer PRIMARY KEY,
  product_id integer,
  valid_at daterange,
  CONSTRAINT variants_product_fk FOREIGN KEY (product_id, PERIOD valid_at) REFERENCES products (id, PERIOD valid_at)
);
CREATE TABLE named_nn (
  a integer CONSTRAINT a_must_be_set NOT NULL,
  b integer NOT NULL,
  c integer CHECK (c > 0) NOT ENFORCED
);
COMMENT ON CONSTRAINT a_must_be_set ON named_nn IS 'not null comment';
