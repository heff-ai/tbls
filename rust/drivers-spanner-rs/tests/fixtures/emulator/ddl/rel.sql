CREATE TABLE Customers (
  CustomerId INT64 NOT NULL,
  Region STRING(10) NOT NULL,
  Email STRING(MAX),
  Name STRING(MAX),
  Body STRING(MAX),
  BodyTokens TOKENLIST AS (TOKENIZE_FULLTEXT(Body)) HIDDEN,
  Embedding ARRAY<FLOAT32>(vector_length=>3),
) PRIMARY KEY (CustomerId, Region);
CREATE UNIQUE INDEX CustomersByEmail ON Customers(Email);
CREATE TABLE Orders (
  CustomerId INT64 NOT NULL,
  Region STRING(10) NOT NULL,
  OrderId INT64 NOT NULL,
  Total NUMERIC,
  ParentOrderId INT64,
  CONSTRAINT FK_OrdersCustomers FOREIGN KEY (CustomerId, Region) REFERENCES Customers (CustomerId, Region) ON DELETE NO ACTION,
) PRIMARY KEY (CustomerId, Region, OrderId),
  INTERLEAVE IN Customers;
CREATE TABLE OrderLines (
  CustomerId INT64 NOT NULL,
  Region STRING(10) NOT NULL,
  OrderId INT64 NOT NULL,
  LineNo INT64 NOT NULL,
  Sku STRING(20),
) PRIMARY KEY (CustomerId, Region, OrderId, LineNo),
  INTERLEAVE IN PARENT Orders ON DELETE CASCADE;
CREATE TABLE Employees (
  EmployeeId INT64 NOT NULL,
  ManagerId INT64,
  Email STRING(MAX),
  CONSTRAINT FK_Manager FOREIGN KEY (ManagerId) REFERENCES Employees (EmployeeId),
) PRIMARY KEY (EmployeeId);
CREATE TABLE Contacts (
  ContactId INT64 NOT NULL,
  CustomerEmail STRING(MAX),
  CONSTRAINT FK_ContactEmail FOREIGN KEY (CustomerEmail) REFERENCES Customers (Email),
) PRIMARY KEY (ContactId);
ALTER TABLE Orders ADD CONSTRAINT FK_SelfOrders FOREIGN KEY (CustomerId, Region, ParentOrderId) REFERENCES Orders (CustomerId, Region, OrderId);
CREATE INDEX OrdersByTotal ON Orders(Total DESC) STORING (ParentOrderId);
CREATE NULL_FILTERED INDEX OrdersByParent ON Orders(CustomerId, Region, ParentOrderId), INTERLEAVE IN Customers;
CREATE UNIQUE NULL_FILTERED INDEX LinesBySku ON OrderLines(Sku);
CREATE SEARCH INDEX CustomersBody ON Customers(BodyTokens);
CREATE VECTOR INDEX CustomersEmb ON Customers(Embedding) WHERE Embedding IS NOT NULL OPTIONS (distance_type = 'COSINE');
CREATE SCHEMA sales;
CREATE TABLE sales.Invoices (
  InvoiceId INT64 NOT NULL,
  CustomerId INT64,
  Region STRING(10),
  CONSTRAINT FK_InvoiceCustomer FOREIGN KEY (CustomerId, Region) REFERENCES Customers (CustomerId, Region),
) PRIMARY KEY (InvoiceId);
CREATE INDEX sales.InvoicesByCustomer ON sales.Invoices(CustomerId);
CREATE TABLE sales.Customers (
  CustomerId INT64 NOT NULL,
  Note STRING(MAX),
) PRIMARY KEY (CustomerId);
CREATE INDEX sales.CustomersByNote ON sales.Customers(Note);
CREATE TABLE Mirror (
  Id INT64 NOT NULL,
  InvoiceId INT64,
  CONSTRAINT FK_MirrorInvoice FOREIGN KEY (InvoiceId) REFERENCES sales.Invoices (InvoiceId),
) PRIMARY KEY (Id);
CREATE VIEW CustomerEmails SQL SECURITY INVOKER AS SELECT c.CustomerId, c.Email FROM Customers AS c;
CREATE VIEW DefinerView SQL SECURITY DEFINER AS SELECT o.OrderId FROM Orders AS o;
CREATE VIEW sales.InvoiceView SQL SECURITY INVOKER AS SELECT i.InvoiceId FROM sales.Invoices AS i;
CREATE CHANGE STREAM OrdersStream FOR Orders, OrderLines(Sku) OPTIONS (retention_period = '36h', value_capture_type = 'NEW_VALUES');
CREATE ROLE reader;
GRANT SELECT ON TABLE Customers TO ROLE reader;
CREATE PROPERTY GRAPH G NODE TABLES (Customers, Employees) EDGE TABLES (Orders SOURCE KEY (CustomerId, Region) REFERENCES Customers DESTINATION KEY (CustomerId, Region) REFERENCES Customers LABEL Placed);
CREATE MODEL M INPUT (x STRING(MAX)) OUTPUT (y STRING(MAX)) REMOTE OPTIONS (endpoint = '//aiplatform.googleapis.com/projects/p/locations/us-central1/endpoints/1')
