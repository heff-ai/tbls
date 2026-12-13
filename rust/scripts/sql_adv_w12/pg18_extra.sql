CREATE TABLE s2.temporal (id int, valid daterange, PRIMARY KEY (id, valid WITHOUT OVERLAPS));
CREATE TABLE s2.nn (a int CONSTRAINT nn_a NOT NULL, b int NOT NULL, CONSTRAINT ck_b CHECK (b>0) NOT ENFORCED);
