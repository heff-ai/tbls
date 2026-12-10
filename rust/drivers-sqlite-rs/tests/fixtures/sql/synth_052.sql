-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE docs (`Title` INTEGER PRIMARY KEY, x varchar (255) DEFAULT -1, "updated" INTEGER, "ü" DEFAULT CURRENT_TIMESTAMP UNIQUE, "user_id" VARCHAR(10), z9 BIGINT GENERATED ALWAYS AS (Title || '') VIRTUAL, "length" double precision COLLATE NOCASE, UNIQUE ("Title", "user_id"), CONSTRAINT tck CHECK (Title != ''));
CREATE INDEX docs_idx0 ON docs (z9 ASC);
CREATE INDEX docs_idx1 ON docs (lower("length")) WHERE length IS NOT NULL;
CREATE INDEX `docs_idx2` ON "docs" (z9 DESC, `updated`);
CREATE TABLE t2 (`status` REAL PRIMARY KEY DESC, "é" DATETIME REFERENCES docs, "key" UNIQUE, `post_id` NUMERIC, UNIQUE ("é", [key]), FOREIGN KEY (post_id) REFERENCES docs
);
CREATE INDEX "t2_idx0" ON "t2" ("post_id");
CREATE INDEX "t2_idx1" ON t2 ("é");
CREATE TABLE t1 (
  Title varchar (255) PRIMARY KEY, "type" NUMERIC DEFAULT X'00', "value" BLOB REFERENCES "docs" (`length`) ON DELETE SET DEFAULT, e TEXT GENERATED ALWAYS AS (Title || '') STORED, x INTEGER, UNIQUE ("x", Title), CHECK (((e + 1) * 2) > 0)
);
CREATE INDEX t1_idx0 ON `t1` ("Title" COLLATE NOCASE, e);
CREATE INDEX [t1_idx1] ON t1 (lower(x), x);
CREATE INDEX t1_idx2 ON t1 (e ASC);
CREATE TABLE users ("a b" BLOB PRIMARY KEY
) STRICT;
CREATE VIEW v_t10 AS SELECT Title, "value" FROM t1;
