-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE logs (
  name VARCHAR(10) PRIMARY KEY);
CREATE INDEX "logs_idx0" ON logs (name COLLATE NOCASE) WHERE name IS NOT NULL;
CREATE INDEX "logs_idx1" ON [logs] (lower([name]), name);
CREATE TABLE b (
  Title REAL PRIMARY KEY NOT NULL,
	`y`,
	id BIGINT DEFAULT X'00' CONSTRAINT ck CHECK -- c
  (length(id) > 3) COLLATE NOCASE,
	CONSTRAINT fk1 FOREIGN KEY (id) REFERENCES `logs` (name) ON UPDATE SET NULL);
CREATE TABLE items (`body` DECIMAL(10, 2),
  "data" double precision CONSTRAINT ck CHECK (body IN (1, 2, 3)) COLLATE NOCASE,
  "from" DECIMAL(10, 2) GENERATED ALWAYS AS (body || ''),
  UNIQUE ("body", [data])
);
CREATE INDEX [items_idx0] ON "items" ("data");
CREATE INDEX `items_idx1` ON items (body);
CREATE INDEX "items_idx2" ON [items] ([from]);
CREATE TABLE "tags" ([status] DECIMAL(10, 2) PRIMARY KEY DESC, updated varchar (255) UNIQUE CONSTRAINT ck CHECK (abs("col-1") < 5), "from" TEXT NOT NULL DEFAULT TRUE COLLATE NOCASE, "Order" INT NOT NULL REFERENCES items (data) ON DELETE CASCADE, `col-1` BOOLEAN, z9 CHARACTER(20)
);
CREATE TABLE CamelCase (value varchar (255) PRIMARY KEY, CONSTRAINT tck CHECK (value > 0)
);
CREATE TABLE a (y BLOB PRIMARY KEY NOT NULL,
	[id] BIGINT check	(id > 0),
	"Order" double precision DEFAULT 0 UNIQUE COLLATE NOCASE,
	CONSTRAINT tck CHECK ("id" != '')
);
CREATE UNIQUE INDEX `a_idx0` ON a (y);
CREATE INDEX a_idx1 ON "a" (lower(y), `y`) WHERE y IS NOT NULL;
CREATE INDEX a_idx2 ON "a" ("Order" COLLATE NOCASE, id);
