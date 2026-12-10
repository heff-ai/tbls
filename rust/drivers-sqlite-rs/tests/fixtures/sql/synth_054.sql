CREATE TABLE orders (post_id INTEGER,
	id DECIMAL(10, 2) NOT NULL,
	"Order" BIGINT CHECK ("idx" LIKE '%(%'),
	`length` varchar (255) DEFAULT '日本' UNIQUE,
	"idx" TEXT DEFAULT (1 + 2),
	PRIMARY KEY ("idx", "length"),
	UNIQUE (length, id)
) WITHOUT ROWID;
CREATE INDEX `orders_idx0` ON orders (id);
