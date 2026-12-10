// Every BSON type, and fields whose type changes between documents.
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_types?authSource=admin
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_types?authSource=admin&multipleFieldType=true
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_mixed?authSource=admin&multipleFieldType=true
var d = db.getSiblingDB('tblsm_types');
d.alltypes.insertOne({
  _id: 1,
  dbl: 1.5,
  str: "s",
  doc: {a: 1},
  arr: [1, 2],
  bin: BinData(0, "AQID"),
  binold: BinData(2, "BAAAAAECAwQ="),
  uuid: UUID("0123456789abcdef0123456789abcdef"),
  undef: undefined,
  oid: ObjectId("5f1d7f3e9d3b2a1c0e4f5a6b"),
  bool: true,
  date: new Date(0),
  nul: null,
  re: /ab+c/i,
  dbptr: DBPointer("ns.coll", ObjectId("5f1d7f3e9d3b2a1c0e4f5a6b")),
  code: Code("function() { return 1; }"),
  codews: Code("function() { return x; }", {x: 1}),
  i32: NumberInt(7),
  ts: Timestamp(1, 2),
  i64: NumberLong(8),
  dec: NumberDecimal("1.5"),
  minkey: MinKey,
  maxkey: MaxKey
});
d.alltypes.insertOne({_id: 2, emptydoc: {}, emptyarr: []});
// Fields whose type changes between documents. Only multipleFieldType=true is deterministic:
// without it a column's type comes from the first document $sample returns (random order).
var m = db.getSiblingDB('tblsm_mixed');
m.mixed.insertMany([
  {_id: 1, v: 1, w: "a", x: NumberLong(1), y: null},
  {_id: 2, v: "a", w: "b", x: 2.5},
  {_id: "three", v: [1], w: {a: 1}, y: true},
  {_id: ObjectId("5f1d7f3e9d3b2a1c0e4f5a6c"), v: NumberInt(1), z: new Date(0)}
]);
