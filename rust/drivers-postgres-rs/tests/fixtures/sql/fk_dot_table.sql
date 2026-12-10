-- A parent table whose name holds a dot: Go cannot find it ("not found table").
CREATE TABLE "a.b" (id integer PRIMARY KEY);
CREATE TABLE child (ab_id integer REFERENCES "a.b" (id));
