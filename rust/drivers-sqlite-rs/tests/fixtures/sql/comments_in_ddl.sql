CREATE TABLE commented ( -- a table with comments
  id INTEGER PRIMARY KEY, /* the id */
  name TEXT NOT NULL, -- CHECK (fake) in a line comment
  /* CHECK (also_fake > 0) in a block comment */
  age INTEGER CHECK (age > 0) -- real one
);
CREATE INDEX commented_name /* idx */ ON commented (name);
CREATE VIEW commented_view AS
  -- FROM fake_table
  SELECT id, name /* FROM other_fake */ FROM commented;
CREATE TRIGGER commented_trg AFTER INSERT ON commented
BEGIN
  -- comment inside trigger
  UPDATE commented SET name = upper(name) WHERE id = NEW.id;
END;
