-- A foreign key column name holding ") REFERENCES": Go's reFK splits it wrongly.
CREATE TABLE parent (id integer PRIMARY KEY, "x) y" integer UNIQUE);
CREATE TABLE child (pid integer, "a, b" integer REFERENCES parent ("x) y"));
