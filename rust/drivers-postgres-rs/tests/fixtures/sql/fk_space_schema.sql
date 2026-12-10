-- A foreign key to a table in a schema whose name holds a space: Go's reFK stops at the
-- space ("can not parse foreign key").
CREATE SCHEMA "Sales Dept";
CREATE TABLE "Sales Dept".orders (id integer PRIMARY KEY);
CREATE TABLE items (order_id integer REFERENCES "Sales Dept".orders (id));
