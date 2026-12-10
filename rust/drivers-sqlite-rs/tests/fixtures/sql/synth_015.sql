CREATE TABLE notes (
  value DATETIME NOT NULL DEFAULT 1.5 check /* c */ (typeof(value) = 'text'), amount NUMERIC NOT NULL COLLATE NOCASE, id, PRIMARY KEY (`value`, "id")
);
CREATE UNIQUE INDEX "notes_idx0" ON notes (amount);
CREATE VIEW "v_notes0" AS SELECT `value`, "amount", id FROM [notes];
CREATE TRIGGER trg_notes AFTER INSERT ON notes BEGIN SELECT 1; END;
