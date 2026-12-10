-- Like lowpriv.sql, but the login only sees dbo.c and dbo.v_c (no FK, no trigger): the
-- analysis succeeds with the visible objects only.
CREATE TABLE dbo.b (id int NOT NULL PRIMARY KEY)
GO
CREATE TABLE dbo.c (id int NOT NULL PRIMARY KEY, n nvarchar(10) NULL DEFAULT (N'x'))
GO
CREATE VIEW dbo.v_c AS SELECT id FROM dbo.c
GO
CREATE USER tbls_rs_low2 FOR LOGIN tbls_rs_low2
GO
GRANT SELECT ON dbo.c TO tbls_rs_low2
GO
GRANT SELECT ON dbo.v_c TO tbls_rs_low2
GO
