-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE `users` (`z9` varchar (255), `x` BOOLEAN);
CREATE INDEX "users_idx0" ON [users] (z9 ASC) WHERE z9 IS NOT NULL;
CREATE INDEX "users_idx1" ON users (lower(z9));
CREATE INDEX `users_idx2` ON "users" (z9);
CREATE TABLE t2 ("CHECK" varchar (255) PRIMARY KEY DESC,
  updated BOOLEAN NOT NULL,
  Title NUMERIC DEFAULT 'x',
  "ü" BIGINT,
  "data" CONSTRAINT ck CHECK	([data] IN (1, 2, 3)) REFERENCES users ("z9"),
  CONSTRAINT tck CHECK ("data"
    > 0));
CREATE TABLE notes (
  user_id DATETIME DEFAULT '日本',
  [col-1] VARCHAR(10) NOT NULL REFERENCES t2 ("ü"),
  [CHECK] VARCHAR(10) NOT NULL REFERENCES "users" ("z9"),
  "a b" DEFAULT '<&>',
  z9,
  "Order" DECIMAL(10, 2) GENERATED ALWAYS AS ("user_id" || '') STORED,
  PRIMARY KEY ("CHECK", "a b"),
  UNIQUE ("a b", "Order")
);
CREATE TABLE [orders] ("y" CHARACTER(20) NOT NULL check (`y` > 0), z9 DATETIME CHECK	(typeof("y") = 'text'), UNIQUE (z9, y), check (y > 0), CONSTRAINT fk3 FOREIGN KEY (y, z9) REFERENCES users (z9, x) ON UPDATE CASCADE
);
CREATE INDEX "orders_idx0" ON orders (lower("y"), y);
CREATE TABLE "hyphen-t" (
  "CHECK" BOOLEAN,
  value,
  "a b" DECIMAL(10, 2) NOT NULL,
  "y" DATETIME DEFAULT (1 + 2) UNIQUE,
  data VARCHAR(10),
  UNIQUE (data, [y])
);
CREATE INDEX `hyphen-t_idx0` ON "hyphen-t" (lower("CHECK"), [CHECK]) WHERE "CHECK" IS NOT NULL;
CREATE INDEX hyphen_t_idx1 ON "hyphen-t" ("a b") WHERE `a b` IS NOT NULL;
