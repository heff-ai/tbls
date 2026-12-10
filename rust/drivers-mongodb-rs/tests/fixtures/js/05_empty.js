// An empty collection; a database that does not exist.
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_empty?authSource=admin
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_nonexistent?authSource=admin
var d = db.getSiblingDB('tblsm_empty');
d.createCollection("e");
d.createCollection("capped", {capped: true, size: 4096, max: 10});
d.capped.insertMany([{_id: 1, a: 1}, {_id: 2, a: 2}]);
d.createCollection("validated", {validator: {a: {$type: "int"}}, collation: {locale: "en"}});
d.validated.insertOne({_id: 1, a: NumberInt(1)});
