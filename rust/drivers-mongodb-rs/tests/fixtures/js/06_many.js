// 150 collections (listCollections batches) and 500 documents (aggregate getMore).
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_many?authSource=admin
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_many?authSource=admin&sampleSize=5
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_many?authSource=admin&sampleSize=499&multipleFieldType=true
var d = db.getSiblingDB('tblsm_many');
for (var i = 0; i < 150; i++) {
  d.getCollection("c" + i).insertOne({_id: i, f: i});
}
var docs = [];
for (var j = 0; j < 500; j++) {
  docs.push({_id: j, a: NumberInt(j), b: "x" + j, c: {d: j}});
}
d.big.insertMany(docs);
