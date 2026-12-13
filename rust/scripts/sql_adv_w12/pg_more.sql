CREATE TABLE s2.parent (id int PRIMARY KEY, pub_id bigint REFERENCES public.parent(id), note text);
COMMENT ON COLUMN s2.parent.note IS '絵文字 😀 and \backslash and <html> & "quotes"';
CREATE VIEW s2.v_cross AS SELECT p.id, sp.note FROM public.parent p LEFT JOIN s2.parent sp ON sp.pub_id = p.id;
CREATE FUNCTION "Odd Schema"."Fn Ödd"(x anyelement) RETURNS anyelement LANGUAGE sql IMMUTABLE AS 'SELECT x';
CREATE TABLE s2.self_ref (id int PRIMARY KEY, parent_id int REFERENCES s2.self_ref(id));
CREATE TABLE s2.wide (c1 int, c2 varchar(10)[], c3 bit varying(5), c4 interval day to second(3), c5 timestamp(0) with time zone, c6 numeric, c7 "char", c8 name, c9 oid, c10 xml, c11 tsvector, c12 money, c13 macaddr8, c14 inet, c15 point, c16 uuid DEFAULT gen_random_uuid());
