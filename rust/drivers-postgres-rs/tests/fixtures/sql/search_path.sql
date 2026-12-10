-- Tables with the same name in several schemas, "$user" in the search path.
CREATE SCHEMA s1;
CREATE SCHEMA s2;
CREATE SCHEMA postgres;
CREATE TABLE s1.t (id integer PRIMARY KEY);
CREATE TABLE s2.t (id integer PRIMARY KEY);
CREATE TABLE public.t (id integer PRIMARY KEY);
CREATE TABLE postgres.owner_tbl (id integer PRIMARY KEY);
CREATE TABLE s2.ref_s2 (t_id integer REFERENCES s2.t (id));
CREATE TABLE s1.ref_s1 (t_id integer REFERENCES s1.t (id));
CREATE TABLE public.ref_public (t_id integer REFERENCES public.t (id), o_id integer REFERENCES postgres.owner_tbl (id));
CREATE VIEW s1.v AS SELECT * FROM s1.t JOIN s2.t USING (id);
CREATE VIEW public.v_unqualified AS SELECT id FROM t;
