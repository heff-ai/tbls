CREATE PROTO BUNDLE (examples.Book, examples.Genre);
CREATE TABLE ProtoTable (
  Id INT64 NOT NULL,
  Book examples.Book,
  Genre examples.Genre,
  Books ARRAY<examples.Book>,
  Genres ARRAY<examples.Genre>,
) PRIMARY KEY (Id)
