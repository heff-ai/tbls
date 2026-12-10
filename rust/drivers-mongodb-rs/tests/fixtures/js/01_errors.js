// Error paths; no setup.
// dsn: mongo://mongoadmin:secret@localhost:27017/test?authSource=admin
// dsn: mongodb://mongoadmin:wrong@localhost:27017/test?authSource=admin
// dsn: mongodb://nosuchuser:secret@localhost:27017/test?authSource=admin
// dsn: mongodb://mongoadmin:secret@localhost:27017/test?authSource=nosuchdb
// dsn: mongodb://mongoadmin:wrong@localhost:27017/test?authSource=admin&authMechanism=SCRAM-SHA-1
// dsn: mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin&sampleSize=-1
// dsn: mongodb://localhost:27017/test
// dsn: mongodb://mongoadmin:secret@localhost:27017/test
// dsn: mongodb://mongoadmin:secret@localhost:27017/?authSource=admin
