-- Many objects (responses larger than one TDS packet), a 300-column table, a view and a
-- comment longer than 8000 bytes (PLP values in several chunks), many procedures.
DECLARE @i int = 1
WHILE @i <= 150
BEGIN
  DECLARE @sql nvarchar(max) = N'CREATE TABLE dbo.t' + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3)
    + N' (id int NOT NULL CONSTRAINT pk_t' + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3) + N' PRIMARY KEY, prev_id int NULL'
    + CASE WHEN @i > 1 THEN N' REFERENCES dbo.t' + RIGHT(N'000' + CAST(@i - 1 AS nvarchar(10)), 3) + N' (id)' ELSE N'' END
    + N', name nvarchar(50) NULL CHECK (len(name) > 0))'
  EXEC (@sql)
  SET @sql = N'CREATE INDEX ix_t' + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3) + N'_name ON dbo.t' + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3) + N' (name, prev_id)'
  EXEC (@sql)
  SET @sql = N'CREATE PROCEDURE dbo.p' + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3) + N' @a int, @b nvarchar(10) AS SELECT @a'
  EXEC (@sql)
  SET @i = @i + 1
END
GO
DECLARE @cols nvarchar(max) = N''
DECLARE @i int = 1
WHILE @i <= 300
BEGIN
  SET @cols = @cols + N', column_with_a_rather_long_name_' + CAST(@i AS nvarchar(10)) + N' nvarchar(20) NULL'
  SET @i = @i + 1
END
DECLARE @sql nvarchar(max) = N'CREATE TABLE dbo.wide (id int NOT NULL PRIMARY KEY' + @cols + N')'
EXEC (@sql)
GO
DECLARE @sel nvarchar(max) = N'SELECT t001.id AS c0'
DECLARE @i int = 2
WHILE @i <= 150
BEGIN
  SET @sel = @sel + N', t' + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3) + N'.name AS name_from_table_number_' + CAST(@i AS nvarchar(10))
  SET @i = @i + 1
END
SET @sel = @sel + N' FROM dbo.t001'
SET @i = 2
WHILE @i <= 150
BEGIN
  SET @sel = @sel + NCHAR(10) + N'  LEFT JOIN dbo.t' + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3) + N' ON t'
    + RIGHT(N'000' + CAST(@i AS nvarchar(10)), 3) + N'.prev_id = t' + RIGHT(N'000' + CAST(@i - 1 AS nvarchar(10)), 3) + N'.id'
  SET @i = @i + 1
END
DECLARE @sql nvarchar(max) = N'CREATE VIEW dbo.v_long AS ' + @sel
EXEC (@sql)
GO
DECLARE @c nvarchar(3700) = REPLICATE(N'長いコメント long comment 😀 ', 160)
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = @c, @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'wide'
GO
