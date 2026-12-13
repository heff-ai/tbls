USE w12adv;
CREATE TABLE self_ref (id int PRIMARY KEY, parent_id int, CONSTRAINT fk_self FOREIGN KEY (parent_id) REFERENCES self_ref(id));
CREATE VIEW v_other AS SELECT e.id FROM w12other.ext e;
CREATE TABLE wide (c1 tinyint(1), c2 mediumtext, c3 year, c4 time(6), c5 double(10,3), c6 float unsigned zerofill, c7 varbinary(10), c8 longblob, c9 char(0), c10 geometry);
