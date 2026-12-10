CREATE TABLE Singers (
  SingerId INT64 NOT NULL,
  FirstName STRING(1024),
  LastName STRING(1024),
  SingerInfo BYTES(MAX),
  FullName STRING(2048) AS (ARRAY_TO_STRING([FirstName, LastName], " ")) STORED,
  Active BOOL NOT NULL DEFAULT (TRUE),
  Score FLOAT64,
  Score32 FLOAT32,
  Amount NUMERIC,
  Born DATE,
  Info JSON,
  Tags ARRAY<STRING(MAX)>,
  Nums ARRAY<INT64>,
  Blobs ARRAY<BYTES(16)>,
  LastUpdated TIMESTAMP OPTIONS (allow_commit_timestamp=true),
  CONSTRAINT score_positive CHECK (Score > 0),
) PRIMARY KEY (SingerId);
CREATE TABLE Albums (
  SingerId INT64 NOT NULL,
  AlbumId INT64 NOT NULL,
  AlbumTitle STRING(MAX),
  MarketingBudget INT64,
) PRIMARY KEY (SingerId, AlbumId),
  INTERLEAVE IN PARENT Singers ON DELETE CASCADE;
CREATE TABLE Songs (
  SingerId INT64 NOT NULL,
  AlbumId INT64 NOT NULL,
  TrackId INT64 NOT NULL,
  SongName STRING(MAX),
  Duration INT64,
) PRIMARY KEY (SingerId, AlbumId, TrackId),
  INTERLEAVE IN PARENT Albums ON DELETE NO ACTION;
CREATE TABLE Venues (
  VenueId INT64 NOT NULL,
  VenueName STRING(100),
  Capacity INT64,
  Ts TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
) PRIMARY KEY (VenueId DESC);
CREATE TABLE Concerts (
  VenueId INT64 NOT NULL,
  SingerId INT64 NOT NULL,
  ConcertDate DATE NOT NULL,
  BeginTime TIMESTAMP,
  EndTime TIMESTAMP,
  TicketPrices ARRAY<INT64>,
  CONSTRAINT FK_ConcertsVenues FOREIGN KEY (VenueId) REFERENCES Venues (VenueId),
  CONSTRAINT FK_ConcertsSingers FOREIGN KEY (SingerId) REFERENCES Singers (SingerId) ON DELETE CASCADE,
) PRIMARY KEY (VenueId, SingerId, ConcertDate);
CREATE TABLE Tickets (
  TicketId STRING(36) NOT NULL,
  VenueId INT64 NOT NULL,
  SingerId INT64 NOT NULL,
  ConcertDate DATE NOT NULL,
  Seat STRING(10),
  CONSTRAINT FK_TicketsConcerts FOREIGN KEY (VenueId, SingerId, ConcertDate) REFERENCES Concerts (VenueId, SingerId, ConcertDate),
) PRIMARY KEY (TicketId);
CREATE INDEX AlbumsByAlbumTitle ON Albums(AlbumTitle);
CREATE INDEX AlbumsByAlbumTitle2 ON Albums(AlbumTitle) STORING (MarketingBudget);
CREATE UNIQUE NULL_FILTERED INDEX SingersByName ON Singers(LastName DESC, FirstName) STORING (Score, Amount);
CREATE INDEX SongsBySingerAlbumSongNameDesc ON Songs(SingerId, AlbumId, SongName DESC), INTERLEAVE IN Albums;
CREATE NULL_FILTERED INDEX SongsByName ON Songs(SongName);
CREATE VIEW SingerNames SQL SECURITY INVOKER AS SELECT Singers.SingerId AS SingerId, Singers.FirstName AS Name FROM Singers;
CREATE CHANGE STREAM EverythingStream FOR ALL;
CREATE CHANGE STREAM SingerStream FOR Singers(FirstName, LastName), Albums;
