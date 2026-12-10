-- Logins tbls_rs_low (SELECT on dbo.a only: metadata of other objects is hidden, so the
-- FK parent's OBJECT_NAME and the trigger definition are NULL) and tbls_rs_ünï (a
-- non-ASCII login name and password, db_owner). The logins are created on master by the
-- case's "create" statements and dropped by its "cleanup" statements.
CREATE TABLE dbo.b (id int NOT NULL PRIMARY KEY)
GO
CREATE TABLE dbo.a (id int NOT NULL PRIMARY KEY, b_id int NULL REFERENCES dbo.b (id))
GO
CREATE TRIGGER dbo.trg_a ON dbo.a AFTER INSERT AS SELECT 1
GO
CREATE TABLE dbo.c (id int NOT NULL PRIMARY KEY)
GO
CREATE VIEW dbo.v_c AS SELECT id FROM dbo.c
GO
CREATE USER tbls_rs_low FOR LOGIN tbls_rs_low
GO
GRANT SELECT ON dbo.a TO tbls_rs_low
GO
GRANT SELECT ON dbo.c TO tbls_rs_low
GO
CREATE USER [tbls_rs_ünï] FOR LOGIN [tbls_rs_ünï]
GO
ALTER ROLE db_owner ADD MEMBER [tbls_rs_ünï]
GO
