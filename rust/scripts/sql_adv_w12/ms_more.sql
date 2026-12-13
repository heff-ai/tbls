CREATE TABLE dbo.self_ref (id int PRIMARY KEY, parent_id int REFERENCES dbo.self_ref(id));
CREATE TABLE [Odd Schema].parent (id int PRIMARY KEY, dbo_id int REFERENCES dbo.parent(id));
