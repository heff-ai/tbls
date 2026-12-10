CREATE TABLE parent (id INTEGER PRIMARY KEY, code TEXT UNIQUE);
CREATE TABLE parent2 (a INT, b INT, label TEXT, PRIMARY KEY (a, b));
CREATE TABLE child (
  id INTEGER PRIMARY KEY,
  parent_id INTEGER REFERENCES parent (id) ON DELETE SET NULL ON UPDATE CASCADE,
  parent_code TEXT REFERENCES parent (code) MATCH FULL,
  pa INT,
  pb INT,
  implicit_parent INTEGER REFERENCES parent,
  FOREIGN KEY (pa, pb) REFERENCES parent2 (a, b) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (pb, pa) REFERENCES parent2
);
CREATE TABLE self_ref (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES self_ref (id), root_id INTEGER REFERENCES self_ref);
CREATE TABLE many_fks (
  id INTEGER PRIMARY KEY,
  f0 INT REFERENCES parent (id), f1 INT REFERENCES parent (id), f2 INT REFERENCES parent (id),
  f3 INT REFERENCES parent (id), f4 INT REFERENCES parent (id), f5 INT REFERENCES parent (id),
  f6 INT REFERENCES parent (id), f7 INT REFERENCES parent (id), f8 INT REFERENCES parent (id),
  f9 INT REFERENCES parent (id), f10 INT REFERENCES parent (id), f11 INT REFERENCES parent (id),
  f12 INT REFERENCES parent (id)
);
CREATE TABLE grand (id INTEGER PRIMARY KEY, child_id INTEGER NOT NULL, FOREIGN KEY (child_id) REFERENCES child (id) ON DELETE RESTRICT);
CREATE VIEW family AS SELECT p.id, c.id AS cid, g.id AS gid FROM parent p JOIN child c ON c.parent_id = p.id LEFT OUTER JOIN grand g ON g.child_id = c.id;
