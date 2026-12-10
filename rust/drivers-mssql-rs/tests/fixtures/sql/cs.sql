-- A case-sensitive database (created with COLLATE Latin1_General_CS_AS): tables whose
-- names differ only in case, and foreign keys between them.
CREATE TABLE dbo.T (id int NOT NULL PRIMARY KEY)
GO
CREATE TABLE dbo.t (id int NOT NULL PRIMARY KEY, T_id int NULL REFERENCES dbo.T (id))
GO
CREATE TABLE dbo.[Ab] (ID int NOT NULL PRIMARY KEY, id int NULL REFERENCES dbo.t (id))
GO
CREATE VIEW dbo.v AS SELECT t.id FROM dbo.t AS t JOIN dbo.T AS u ON u.id = t.T_id
GO
