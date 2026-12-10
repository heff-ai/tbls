-- Edge cases of drivers/mssql: schemas, quoted / unicode identifiers, comments with
-- newlines and emoji, alias types, every key / FK action / CHECK form, system-named
-- constraints, index kinds (filtered, included columns, descending, columnstore, XML,
-- spatial, disabled, on a view), triggers (AFTER, INSTEAD OF on a view, CRLF text),
-- views (of views, schema-bound, indexed, encrypted, trailing whitespace / semicolon,
-- cross-database reference), temporal and partitioned tables, functions and procedures.
CREATE SCHEMA sales
GO
CREATE SCHEMA [日本語 スキーマ]
GO
CREATE TYPE dbo.phone FROM varchar(20) NOT NULL
GO
CREATE TYPE sales.amount FROM decimal(12, 2) NULL
GO
CREATE TYPE dbo.id_list AS TABLE (id int NOT NULL PRIMARY KEY)
GO
CREATE SEQUENCE dbo.seq_users AS int START WITH 100
GO
CREATE TABLE dbo.users (
  id int IDENTITY(1, 1) NOT NULL,
  email nvarchar(255) NOT NULL,
  phone dbo.phone,
  [display name] nvarchar(100) NULL CONSTRAINT df_users_display DEFAULT (N'anon ✨'),
  created datetime2(3) NOT NULL DEFAULT (sysdatetime()),
  code int NOT NULL DEFAULT (NEXT VALUE FOR dbo.seq_users),
  score AS (id * 2) PERSISTED,
  CONSTRAINT pk_users PRIMARY KEY CLUSTERED (id),
  CONSTRAINT uq_users_email UNIQUE (email),
  UNIQUE (phone),
  CHECK (len(email) > 3),
  CONSTRAINT ck_users_names CHECK ([display name] <> email)
)
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'Users ✨ table
with a newline, "quotes" and a tab	here', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'users'
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'e-mail 📧', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'users', @level2type = N'COLUMN', @level2name = N'email'
GO
EXEC sys.sp_addextendedproperty @name = N'Other', @value = N'not a description', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'users', @level2type = N'COLUMN', @level2name = N'phone'
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = 42, @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'users', @level2type = N'COLUMN', @level2name = N'code'
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = NULL, @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'users', @level2type = N'COLUMN', @level2name = N'created'
GO
CREATE TABLE sales.orders (
  order_id int NOT NULL,
  line_no smallint NOT NULL,
  user_id int NULL,
  user_email nvarchar(255) NULL,
  amount sales.amount,
  note nvarchar(max),
  PRIMARY KEY NONCLUSTERED (order_id, line_no),
  CONSTRAINT fk_orders_users FOREIGN KEY (user_id) REFERENCES dbo.users (id) ON DELETE SET NULL ON UPDATE CASCADE,
  FOREIGN KEY (user_email) REFERENCES dbo.users (email)
)
GO
CREATE CLUSTERED INDEX cix_orders_user ON sales.orders (user_id DESC, order_id)
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'Orders in another schema', @level0type = N'SCHEMA', @level0name = N'sales', @level1type = N'TABLE', @level1name = N'orders'
GO
CREATE TABLE sales.order_items (
  order_id int NOT NULL,
  line_no smallint NOT NULL,
  sku varchar(32) NOT NULL,
  qty int NOT NULL CHECK (qty > 0),
  price money NOT NULL DEFAULT ((1) + (2)),
  CONSTRAINT pk_items PRIMARY KEY (order_id, line_no, sku),
  FOREIGN KEY (order_id, line_no) REFERENCES sales.orders (order_id, line_no) ON DELETE CASCADE
)
GO
CREATE INDEX ix_items_sku ON sales.order_items (sku DESC) INCLUDE (qty, price) WHERE qty > 10
GO
CREATE UNIQUE NONCLUSTERED INDEX ux_items_qty ON sales.order_items (qty, sku)
GO
CREATE TABLE dbo.dup (id int NOT NULL CONSTRAINT pk_dbo_dup PRIMARY KEY)
GO
CREATE TABLE sales.dup (
  id int NOT NULL CONSTRAINT pk_sales_dup PRIMARY KEY,
  dbo_dup_id int NULL CONSTRAINT fk_sales_dup_dbo FOREIGN KEY REFERENCES dbo.dup (id) ON DELETE NO ACTION,
  def_id int NOT NULL DEFAULT (0) CONSTRAINT fk_sales_dup_default FOREIGN KEY REFERENCES dbo.dup (id) ON DELETE SET DEFAULT
)
GO
CREATE TABLE dbo.[a.b] (
  id int NOT NULL PRIMARY KEY,
  sales_dup_id int NULL REFERENCES sales.dup (id)
)
GO
CREATE TABLE [日本語 スキーマ].[テーブル "1"] (
  [列]] A] int NOT NULL PRIMARY KEY,
  [self ref] int NULL REFERENCES [日本語 スキーマ].[テーブル "1"] ([列]] A]),
  [a.b_id] int NULL REFERENCES dbo.[a.b] (id),
  [ünïcödé] nvarchar(10) NULL DEFAULT (N'日本😀')
)
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'テーブル 😀
二行目', @level0type = N'SCHEMA', @level0name = N'日本語 スキーマ', @level1type = N'TABLE', @level1name = N'テーブル "1"'
GO
CREATE TABLE dbo.heap (a int, b nvarchar(10))
GO
CREATE TABLE dbo.empty_comment (id int NOT NULL)
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'empty_comment'
GO
CREATE TABLE dbo.facts (
  id int NOT NULL,
  a int NOT NULL,
  b int NOT NULL,
  c AS (a + b),
  CONSTRAINT pk_facts PRIMARY KEY NONCLUSTERED (id) WITH (IGNORE_DUP_KEY = ON)
)
GO
CREATE NONCLUSTERED COLUMNSTORE INDEX ncci_facts ON dbo.facts (b, a)
GO
CREATE INDEX ix_facts_c ON dbo.facts (c)
GO
CREATE INDEX ix_facts_disabled ON dbo.facts (b) INCLUDE (a)
GO
ALTER INDEX ix_facts_disabled ON dbo.facts DISABLE
GO
CREATE TABLE dbo.docs (
  id int NOT NULL CONSTRAINT pk_docs PRIMARY KEY CLUSTERED,
  doc xml NULL,
  place geography NULL,
  shape geometry NULL,
  node hierarchyid NULL
)
GO
CREATE PRIMARY XML INDEX pxi_docs ON dbo.docs (doc)
GO
CREATE SPATIAL INDEX six_docs ON dbo.docs (place)
GO
ALTER TABLE dbo.docs WITH NOCHECK ADD CONSTRAINT ck_docs_id CHECK (id > 0)
GO
ALTER TABLE dbo.docs NOCHECK CONSTRAINT ck_docs_id
GO
CREATE TABLE dbo.emp (
  id int NOT NULL PRIMARY KEY CLUSTERED,
  name nvarchar(50) NOT NULL,
  valid_from datetime2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL,
  valid_to datetime2 GENERATED ALWAYS AS ROW END HIDDEN NOT NULL,
  PERIOD FOR SYSTEM_TIME (valid_from, valid_to)
) WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.emp_history))
GO
CREATE PARTITION FUNCTION pf_parted (int) AS RANGE LEFT FOR VALUES (10, 20)
GO
CREATE PARTITION SCHEME ps_parted AS PARTITION pf_parted ALL TO ([PRIMARY])
GO
CREATE TABLE dbo.parted (
  id int NOT NULL,
  v nvarchar(10) NULL,
  CONSTRAINT pk_parted PRIMARY KEY (id)
) ON ps_parted (id)
GO
CREATE INDEX ix_parted_v ON dbo.parted (v) ON ps_parted (id)
GO
CREATE TRIGGER dbo.trg_users_b ON dbo.users AFTER INSERT AS
BEGIN
  SET NOCOUNT ON;
END
GO
CREATE TRIGGER dbo.trg_users_a ON dbo.users AFTER UPDATE, DELETE AS SELECT 1
GO
DECLARE @s nvarchar(max) = N'CREATE TRIGGER sales.trg_items ON sales.order_items FOR INSERT' + NCHAR(13) + NCHAR(10) + N'AS' + NCHAR(13) + NCHAR(10) + N'  SET NOCOUNT ON;  '
EXEC (@s)
GO
CREATE VIEW dbo.v_users AS SELECT id, email FROM dbo.users
GO
CREATE VIEW dbo.v_users_of_view AS
  SELECT u.id, o.order_id FROM dbo.v_users AS u INNER JOIN sales.orders AS o ON o.user_id = u.id;
GO
DECLARE @s nvarchar(max) = N'CREATE VIEW sales.v_trailing AS SELECT 1 AS one  ' + NCHAR(13) + NCHAR(10) + NCHAR(9) + N'  '
EXEC (@s)
GO
CREATE VIEW dbo.v_bound WITH SCHEMABINDING AS
SELECT o.order_id, COUNT_BIG(*) AS lines FROM sales.order_items AS o GROUP BY o.order_id
GO
CREATE UNIQUE CLUSTERED INDEX cix_v_bound ON dbo.v_bound (order_id)
GO
CREATE VIEW dbo.v_secret WITH ENCRYPTION AS SELECT 1 AS hidden
GO
CREATE VIEW dbo.v_cross_db AS SELECT u.id FROM testdb.dbo.users AS u
GO
CREATE VIEW [日本語 スキーマ].[ビュー] AS SELECT [列]] A] AS a FROM [日本語 スキーマ].[テーブル "1"]
GO
EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'A view comment', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'VIEW', @level1name = N'v_users'
GO
CREATE TRIGGER dbo.trg_v_users ON dbo.v_users INSTEAD OF INSERT AS SELECT 1
GO
CREATE FUNCTION dbo.f_scalar (@a int, @b nvarchar(10) = N'x') RETURNS nvarchar(20) AS
BEGIN
  RETURN @b
END
GO
CREATE FUNCTION sales.f_inline (@id int) RETURNS TABLE AS RETURN (SELECT * FROM sales.orders WHERE order_id = @id)
GO
CREATE FUNCTION dbo.f_multi () RETURNS @t TABLE (x int) AS
BEGIN
  INSERT INTO @t VALUES (1);
  RETURN
END
GO
CREATE FUNCTION dbo.[関数 😀] (@p dbo.phone) RETURNS int AS BEGIN RETURN 1 END
GO
CREATE PROCEDURE dbo.p_no_params AS SELECT 1
GO
CREATE PROCEDURE sales.p_params @ids dbo.id_list READONLY, @out int OUTPUT, @d datetime2(3) = NULL AS SET @out = 1
GO
CREATE PROCEDURE dbo.p_secret WITH ENCRYPTION AS SELECT 2
GO
CREATE SYNONYM dbo.syn_users FOR dbo.users
GO
