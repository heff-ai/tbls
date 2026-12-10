-- A database whose default collation is UTF-8 (created with COLLATE
-- Latin1_General_100_CI_AS_SC_UTF8): varchar lengths are bytes, non-ASCII text in
-- defaults, CHECK constraints, comments and identifiers.
CREATE TABLE dbo.[ütf8 テーブル] (
  id int NOT NULL CONSTRAINT [pk_ütf8] PRIMARY KEY,
  v varchar(20) NOT NULL DEFAULT ('日本語'),
  c char(4) NULL CHECK (c <> 'ä'),
  n nvarchar(20) NULL,
  m varchar(max) NULL
)
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = 'varchar comment ü 😀', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'ütf8 テーブル'
GO
CREATE VIEW dbo.[vüe] AS SELECT v AS [vé] FROM dbo.[ütf8 テーブル] WHERE v <> 'ß'
GO
