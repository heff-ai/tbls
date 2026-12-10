CREATE TABLE notes (
  "key" BOOLEAN PRIMARY KEY DESC UNIQUE,
  post_id DATETIME GENERATED ALWAYS AS ("key" || '') STORED,
  "código" Check ("from" > 0),
  user_id CHARACTER(20),
  "x" TEXT NOT NULL DEFAULT 'x' UNIQUE,
  "from" varchar (255) DEFAULT 'it''s' check	("key" LIKE '%(%'));
CREATE INDEX "notes_idx0" ON `notes` ("key");
CREATE VIEW v_notes0 AS SELECT "key" FROM `notes`;
CREATE VIEW v_notes1 AS SELECT user_id, "from" FROM "notes";
CREATE VIRTUAL TABLE "fts_5" USING fts5(a, b);
