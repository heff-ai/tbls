-- A LATIN1 database: the server converts names and comments to UTF8 for the client.
CREATE TABLE café (crème text DEFAULT 'brûlée', id integer PRIMARY KEY);
COMMENT ON TABLE café IS 'Ça coûte ¤?';
CREATE TABLE piñata (café_id integer REFERENCES café (id));
