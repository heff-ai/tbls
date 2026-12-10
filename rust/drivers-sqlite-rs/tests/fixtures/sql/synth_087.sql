CREATE TABLE notes ("idx" BIGINT PRIMARY KEY DESC UNIQUE,
  "col-1" BLOB CHECK	((("col-1" + 1) * 2) > 0),
  "Order" VARCHAR(10) DEFAULT 'it''s',
  UNIQUE ("idx", `col-1`));
CREATE INDEX `notes_idx0` ON notes ([idx] DESC);
CREATE TABLE items (
  id INT PRIMARY KEY UNIQUE Check /* c */ (z9 IS NOT NULL),
	"col-1" NUMERIC UNIQUE CHECK -- c
  (z9 BETWEEN 0 AND 10),
	status varchar (255) NOT NULL,
	y BOOLEAN REFERENCES "notes" ("Order") ON DELETE SET DEFAULT,
	z9
);
CREATE INDEX "items_idx0" ON "items" (y, "col-1");
CREATE VIEW v_items0 AS
  SELECT status, y, `z9`, "col-1" FROM items;
