-- A foreign key on a column whose name contains ", ": the STRING_AGG list is split on
-- ", ", and the relation lookup fails with "not found column 'a' on table 'child'".
CREATE TABLE dbo.parent (id int NOT NULL PRIMARY KEY)
GO
CREATE TABLE dbo.child (
  id int NOT NULL PRIMARY KEY,
  [a, b] int NULL REFERENCES dbo.parent (id)
)
GO
