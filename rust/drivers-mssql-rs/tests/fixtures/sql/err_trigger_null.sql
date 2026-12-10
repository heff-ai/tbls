-- An encrypted trigger: sys.sql_modules.definition is NULL and drivers/mssql scans it
-- into a Go string, so Analyze fails with database/sql's Scan error.
CREATE TABLE dbo.t (id int NOT NULL PRIMARY KEY)
GO
CREATE TRIGGER dbo.trg_secret ON dbo.t WITH ENCRYPTION AFTER INSERT AS SELECT 1
GO
