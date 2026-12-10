CREATE TABLE singers (
  singer_id bigint NOT NULL PRIMARY KEY,
  first_name varchar(1024),
  last_name varchar,
  info bytea,
  active boolean DEFAULT true,
  score float8,
  score4 float4,
  amount numeric,
  born date,
  ts timestamptz,
  doc jsonb,
  tags varchar[],
  CONSTRAINT chk CHECK (score > 0)
);
CREATE TABLE albums (
  singer_id bigint NOT NULL,
  album_id bigint NOT NULL,
  title text,
  PRIMARY KEY (singer_id, album_id)
) INTERLEAVE IN PARENT singers ON DELETE CASCADE;
CREATE TABLE reviews (
  review_id bigint NOT NULL PRIMARY KEY,
  singer_id bigint,
  CONSTRAINT fk_rev FOREIGN KEY (singer_id) REFERENCES singers (singer_id)
);
CREATE INDEX albums_by_title ON albums (title);
CREATE UNIQUE INDEX singers_by_name ON singers (last_name, first_name);
CREATE VIEW singer_names SQL SECURITY INVOKER AS SELECT singers.singer_id AS id FROM singers;
