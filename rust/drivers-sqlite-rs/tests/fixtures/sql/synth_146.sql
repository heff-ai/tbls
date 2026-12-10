CREATE TABLE [notes] (x varchar (255) PRIMARY KEY,
	Title DATETIME NOT NULL Check  (abs(Title) < 5),
	"name" DECIMAL(10, 2) DEFAULT '',
	"amount" varchar (255) NOT NULL,
	UNIQUE (Title, amount),
	CONSTRAINT tck CHECK (Title != ''));
CREATE INDEX notes_idx0 ON notes (amount);
CREATE TABLE `orders` ("Order" TEXT PRIMARY KEY, Title INTEGER GENERATED ALWAYS AS ("Order" || '') STORED, "código" NUMERIC GENERATED ALWAYS AS ([Order] || '') STORED, "body" BOOLEAN NOT NULL Check (typeof("Order") = 'text') COLLATE NOCASE REFERENCES "notes" ("name") ON DELETE NO ACTION, UNIQUE ("código", "Order"), CONSTRAINT fk1 FOREIGN KEY (Title, "Order") REFERENCES "notes" (amount, x) ON UPDATE CASCADE MATCH SIMPLE
);
CREATE INDEX `orders_idx0` ON orders ("Order");
CREATE UNIQUE INDEX orders_idx1 ON "orders" ("Title" DESC);
