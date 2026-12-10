CREATE TABLE orphan (id INTEGER PRIMARY KEY, ghost_id INT REFERENCES ghost (id));
