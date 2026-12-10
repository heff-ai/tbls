-- A SQL_ASCII database holding a name that is not UTF-8 (byte 0xE9, LATIN1 é): the server
-- fails the table query after the first row ("invalid byte sequence for encoding UTF8"); Go
-- never checks rows.Err(), so the table is silently missing from the schema.
CREATE TABLE plain (id integer);
DO $$ BEGIN EXECUTE 'CREATE TABLE "caf' || convert_from('\xe9'::bytea, 'SQL_ASCII') || '" (id integer)'; END $$;
