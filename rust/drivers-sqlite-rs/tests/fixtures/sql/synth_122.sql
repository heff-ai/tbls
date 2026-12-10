-- synthetic schema
PRAGMA foreign_keys = ON;
CREATE TABLE "t1" (
  "type" TEXT PRIMARY KEY NOT NULL, "id" REAL NOT NULL, value REAL, "Order" varchar (255), user_id REAL NOT NULL DEFAULT CURRENT_TIMESTAMP UNIQUE, UNIQUE (value, id)
);
CREATE INDEX `t1_idx0` ON t1 ("type");
CREATE TABLE `a` ("é" INTEGER COLLATE NOCASE, data INT, name INT, "from" REAL NOT NULL UNIQUE, "名前" INT DEFAULT (datetime('now')) REFERENCES t1 (`type`), "y" INTEGER NOT NULL, "key" ANY NOT NULL DEFAULT '', PRIMARY KEY (name, `from`)) STRICT;
CREATE TABLE logs (
  `status` VARCHAR(10) PRIMARY KEY CONSTRAINT ck CHECK (((status + 1) * 2) > 0),
  length TEXT
) WITHOUT ROWID;
CREATE INDEX logs_idx0 ON "logs" (lower(status));
CREATE TABLE "hyphen-t" ("Title" NUMERIC PRIMARY KEY, body TEXT GENERATED ALWAYS AS (Title || '') VIRTUAL, status DECIMAL(10, 2), UNIQUE (`Title`, status)
);
CREATE INDEX hyphen_t_idx0 ON "hyphen-t" ("Title" COLLATE NOCASE, status);
CREATE TABLE CamelCase (id double precision PRIMARY KEY REFERENCES [logs] (length),
  `ü`,
  "é" INT DEFAULT NULL
);
CREATE INDEX `CamelCase_idx0` ON CamelCase ("ü");
CREATE INDEX [CamelCase_idx1] ON "CamelCase" (id);
CREATE TABLE notes ("col-1" BLOB NOT NULL,
	"CHECK" DECIMAL(10, 2) NOT NULL,
	PRIMARY KEY ("col-1", "CHECK"),
	CHECK (typeof([col-1]) = 'text')
) WITHOUT ROWID;
CREATE VIEW "v_hyphen-t0" AS	SELECT Title FROM [hyphen-t];
