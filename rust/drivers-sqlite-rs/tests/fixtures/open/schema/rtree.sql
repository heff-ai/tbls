PRAGMA page_size=512;

CREATE VIRTUAL TABLE r1 USING rtree(id, minx, maxx);
CREATE VIRTUAL TABLE r2 USING rtree(id, minx, maxx, miny, maxy);
CREATE VIRTUAL TABLE r3 USING rtree_i32(id, x0, x1, y0, y1, z0, z1);
CREATE VIRTUAL TABLE r4 USING rtree(id, minx, maxx, +name TEXT, +n INT);
CREATE VIRTUAL TABLE r5 USING rtree(id, a, b, c, d, e, f, g, h, i, j);
INSERT INTO r2 VALUES (1, 0, 1, 0, 1);
