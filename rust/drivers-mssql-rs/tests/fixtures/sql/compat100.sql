-- Compatibility level 100 (SQL Server 2008): STRING_AGG ... WITHIN GROUP is a syntax error,
-- so Analyze fails with the server's error.
ALTER DATABASE CURRENT SET COMPATIBILITY_LEVEL = 100
GO
CREATE TABLE dbo.t (id int NOT NULL PRIMARY KEY)
GO
