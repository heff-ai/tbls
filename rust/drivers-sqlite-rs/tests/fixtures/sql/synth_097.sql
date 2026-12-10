CREATE TABLE users ([name] BOOLEAN NOT NULL CONSTRAINT ck CHECK /* c */ ("Order" BETWEEN 0 AND 10),
  "updated" NUMERIC,
  `length` NUMERIC NOT NULL,
  [Title] BIGINT DEFAULT 'x',
  "Order" REAL DEFAULT 'it''s' UNIQUE,
  x CHARACTER(20),
  PRIMARY KEY (x, `updated`)
);
CREATE TABLE a (
  updated BLOB PRIMARY KEY DESC REFERENCES "users" ([x]), z9 varchar (255) UNIQUE, body CHARACTER(20) NOT NULL REFERENCES "users" ("Order") ON DELETE SET NULL, "from" double precision NOT NULL check
  ((value >= 0 AND value < 100)), value double precision UNIQUE check ("from" > 0), FOREIGN KEY ([from], updated) REFERENCES users);
