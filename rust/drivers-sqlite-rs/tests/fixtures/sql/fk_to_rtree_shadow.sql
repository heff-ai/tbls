CREATE VIRTUAL TABLE boxes USING rtree(id, x0, x1);
CREATE TABLE r (id INTEGER PRIMARY KEY, node INT REFERENCES boxes_node (nodeno));
