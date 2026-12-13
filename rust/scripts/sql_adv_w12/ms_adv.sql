IF DB_ID('w12adv') IS NOT NULL BEGIN ALTER DATABASE w12adv SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE w12adv; END
GO
CREATE DATABASE w12adv COLLATE Japanese_CI_AS;
GO
USE w12adv;
GO
CREATE SCHEMA [Odd Schema];
GO
CREATE TYPE dbo.Phone FROM varchar(20) NOT NULL;
GO
CREATE TABLE dbo.parent (
  id int IDENTITY(10,5) NOT NULL CONSTRAINT pk_parent PRIMARY KEY NONCLUSTERED,
  code nvarchar(40) NOT NULL CONSTRAINT uq_code UNIQUE,
  ph dbo.Phone,
  total AS (id * 2) PERSISTED,
  vc varchar(max) SPARSE NULL,
  x xml,
  h hierarchyid,
  geo geography,
  rv rowversion,
  g uniqueidentifier DEFAULT newsequentialid(),
  m money DEFAULT 1.5,
  dt2 datetime2(3) DEFAULT sysdatetime(),
  dto datetimeoffset(7),
  [weird ]] col] int CHECK ([weird ]] col] > 0),
  vb varbinary(max),
  t ntext,
  im image,
  sv sql_variant
);
GO
EXEC sp_addextendedproperty 'MS_Description', N'親テーブル | pipe
newline', 'SCHEMA', 'dbo', 'TABLE', 'parent';
EXEC sp_addextendedproperty 'MS_Description', N'コード', 'SCHEMA', 'dbo', 'TABLE', 'parent', 'COLUMN', 'code';
GO
CREATE TABLE dbo.child (
  id int NOT NULL, a int NOT NULL, pid int,
  CONSTRAINT pk_child PRIMARY KEY CLUSTERED (id, a),
  CONSTRAINT fk_child FOREIGN KEY (pid) REFERENCES dbo.parent (id) ON DELETE CASCADE ON UPDATE NO ACTION
);
CREATE TABLE [Odd Schema].[gränd child] (x int, y int, CONSTRAINT fk_gc FOREIGN KEY (x, y) REFERENCES dbo.child (id, a));
CREATE NONCLUSTERED INDEX ix_filtered ON dbo.parent (code) INCLUDE (m) WHERE m > 0;
CREATE NONCLUSTERED COLUMNSTORE INDEX ix_cs ON dbo.child (id, a);
GO
CREATE TABLE dbo.temporal (id int PRIMARY KEY, v int,
  vf datetime2 GENERATED ALWAYS AS ROW START NOT NULL, vt datetime2 GENERATED ALWAYS AS ROW END NOT NULL,
  PERIOD FOR SYSTEM_TIME (vf, vt)) WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.temporal_history));
GO
CREATE SEQUENCE dbo.seq1 START WITH 1;
CREATE SYNONYM dbo.syn1 FOR dbo.parent;
GO
CREATE VIEW dbo.v1 WITH SCHEMABINDING AS SELECT p.id, c.a FROM dbo.parent p JOIN dbo.child c ON c.pid = p.id;
GO
CREATE UNIQUE CLUSTERED INDEX ix_v1 ON dbo.v1 (id, a);
GO
CREATE PROCEDURE dbo.proc1 @a int, @b nvarchar(10) OUTPUT AS SELECT @b = N'x';
GO
CREATE FUNCTION dbo.fn_tab (@a int) RETURNS TABLE AS RETURN (SELECT @a AS a);
GO
CREATE FUNCTION dbo.fn_scalar (@a int) RETURNS int AS BEGIN RETURN @a + 1 END;
GO
CREATE TRIGGER dbo.trg1 ON dbo.parent AFTER INSERT, UPDATE AS BEGIN SET NOCOUNT ON; END;
GO
CREATE TABLE dbo.[table.with.dots] ([c.1] int);
GO
