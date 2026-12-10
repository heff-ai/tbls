CREATE TABLE `a` (
  [ü] REAL PRIMARY KEY NOT NULL, `col-1` CHARACTER(20) GENERATED ALWAYS AS ([ü] || ''), "body" varchar (255), `Order` varchar (255) NOT NULL, status BOOLEAN UNIQUE, [z9] CHARACTER(20) DEFAULT 'x');
CREATE TABLE t2 ("user_id" PRIMARY KEY,
	"idx" CHARACTER(20) REFERENCES "a" ([col-1]),
	amount DECIMAL(10, 2) DEFAULT '',
	"from" NUMERIC NOT NULL
);
CREATE TABLE "notes" (
  length double precision PRIMARY KEY NOT NULL,
  [idx] INTEGER,
  CONSTRAINT tck CHECK (typeof(length) = 'text'));
CREATE INDEX notes_idx0 ON notes (lower("idx"));
CREATE TABLE snake_case_t ("x" CHARACTER(20) Check /* c */ (x > 0),
	CONSTRAINT tck CHECK (x BETWEEN 0 AND 10));
CREATE TABLE t1 (
  Title CHARACTER(20) PRIMARY KEY,
	data REAL NOT NULL,
	"a b" INTEGER NOT NULL CONSTRAINT ck CHECK
  ([a b]
    > 0) REFERENCES notes (length) ON DELETE RESTRICT,
	CONSTRAINT fk4 FOREIGN KEY (`data`) REFERENCES [snake_case_t] (x) ON UPDATE NO ACTION
);
CREATE VIEW v_t10 AS	SELECT t.Title AS c0, u.user_id AS c1 FROM "t1" AS t  LEFT JOIN [t2] AS u ON 1 = 1;
CREATE VIEW "v_a1" AS SELECT t."ü" AS c0, u.x AS c1 FROM "a" AS t LEFT JOIN snake_case_t AS u ON 1 = 1;
CREATE VIEW v_notes2 AS  SELECT "idx" FROM "notes";
