CREATE TABLE b (
  "col-1" TEXT
);
CREATE INDEX "b_idx0" ON b (lower(`col-1`), "col-1");
CREATE INDEX b_idx1 ON b ("col-1" COLLATE NOCASE);
CREATE TABLE tags (
  z9 REAL PRIMARY KEY DESC, "col-1" TEXT UNIQUE, x REAL Check /* c */ (length(z9) > 6), UNIQUE ("col-1", x), CONSTRAINT fk1 FOREIGN KEY ("col-1") REFERENCES "b" ("col-1"));
CREATE TABLE t1 (
  check_col TEXT PRIMARY KEY COLLATE NOCASE REFERENCES "b" ("col-1"),
  "idx" REAL,
  "名前" double precision UNIQUE REFERENCES "tags" (x) ON DELETE NO ACTION,
  UNIQUE ("idx", "名前")
);
CREATE TABLE [items] ([user_id] PRIMARY KEY NOT NULL, status double precision DEFAULT 'it''s', CONSTRAINT tck CHECK (status
    > 0)
);
CREATE INDEX items_idx0 ON `items` (status DESC);
CREATE TABLE "hyphen-t" (
  post_id varchar (255) PRIMARY KEY NOT NULL REFERENCES "b" ("col-1")
);
CREATE UNIQUE INDEX hyphen_t_idx0 ON "hyphen-t" (post_id);
CREATE TABLE users (
  "código" PRIMARY KEY
) WITHOUT ROWID;
CREATE UNIQUE INDEX users_idx0 ON `users` ("código");
CREATE VIEW "v_tags0" AS -- c
  SELECT t.z9 AS c0, u."código" AS c1 FROM tags AS t /* c */ LEFT JOIN "users" AS u ON 1 = 1;
CREATE TRIGGER trg_items AFTER INSERT ON items BEGIN SELECT 1; END;
