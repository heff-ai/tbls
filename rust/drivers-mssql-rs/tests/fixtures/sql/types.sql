-- Every column type convertColumnType sees, alias types of each, and NULL / NOT NULL.
CREATE TYPE dbo.ssn FROM char(11) NOT NULL
GO
CREATE TYPE dbo.big_text FROM nvarchar(max) NULL
GO
CREATE TYPE dbo.flag FROM bit NOT NULL
GO
CREATE TYPE dbo.ts FROM datetime2(0) NULL
GO
CREATE TYPE dbo.geo FROM varbinary(max) NULL
GO
CREATE TABLE dbo.all_types (
  c_tinyint tinyint, c_smallint smallint, c_int int NOT NULL, c_bigint bigint,
  c_bit bit, c_decimal decimal(18, 4), c_decimal_default decimal, c_numeric numeric(5, 0),
  c_money money, c_smallmoney smallmoney, c_float float, c_float24 float(24), c_real real,
  c_date date, c_time time, c_time0 time(0), c_datetime datetime, c_datetime2 datetime2,
  c_datetime2_0 datetime2(0), c_smalldatetime smalldatetime, c_dto datetimeoffset(2),
  c_dto_default datetimeoffset,
  c_char char(10), c_char1 char, c_varchar varchar(10), c_varchar_max varchar(max),
  c_nchar nchar(5), c_nchar1 nchar, c_nvarchar nvarchar(50), c_nvarchar_max nvarchar(max),
  c_binary binary(8), c_varbinary varbinary(16), c_varbinary_max varbinary(max),
  c_text text, c_ntext ntext, c_image image, c_xml xml, c_guid uniqueidentifier,
  c_variant sql_variant, c_hierarchyid hierarchyid, c_geometry geometry,
  c_geography geography, c_rowversion rowversion, c_sysname sysname,
  c_ssn dbo.ssn, c_big_text dbo.big_text, c_flag dbo.flag, c_ts dbo.ts, c_geo dbo.geo,
  c_varchar_8000 varchar(8000), c_nvarchar_4000 nvarchar(4000),
  c_utf8 varchar(20) COLLATE Latin1_General_100_CI_AS_SC_UTF8
)
GO
CREATE TABLE dbo.defaults (
  d_int int DEFAULT 0,
  d_neg int DEFAULT -1,
  d_str varchar(10) DEFAULT 'x''y',
  d_nstr nvarchar(10) DEFAULT N'日本',
  d_now datetime DEFAULT getdate(),
  d_guid uniqueidentifier DEFAULT newid(),
  d_expr int DEFAULT ((1 + 2) * 3),
  d_null int DEFAULT NULL,
  d_bin varbinary(4) DEFAULT 0x00FF
)
GO
