CREATE VIRTUAL TABLE boxes USING rtree(id, x0, x1, y0, y1);
CREATE TABLE boxes_meta (id INTEGER PRIMARY KEY REFERENCES boxes (id), label TEXT);
