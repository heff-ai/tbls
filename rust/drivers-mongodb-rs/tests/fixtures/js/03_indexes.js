// Index kinds and option types.
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_idx?authSource=admin
var d = db.getSiblingDB('tblsm_idx');
d.c.insertOne({_id: 1, a: 1, b: "x", loc: [0, 0], geo: {type: "Point", coordinates: [0, 0]}, t: "hello", n: {m: 1}, ts: new Date(0)});
d.c.createIndex({a: 1});
d.c.createIndex({a: -1, b: 1}, {name: "compound_desc"});
d.c.createIndex({b: 1}, {unique: true});
d.c.createIndex({n: 1}, {unique: false, name: "explicit_non_unique"});
d.c.createIndex({"n.m": 1}, {sparse: true, unique: true, name: "sparse_unique"});
d.c.createIndex({ts: 1}, {expireAfterSeconds: 3600});
d.c.createIndex({t: "text"});
d.c.createIndex({geo: "2dsphere"});
d.c.createIndex({loc: "2d"});
d.c.createIndex({b: "hashed"});
d.c.createIndex({"$**": 1}, {name: "wildcard"});
d.c.createIndex({a: NumberInt(1), b: NumberLong(-1)}, {name: "int_keys"});
d.c.createIndex({a: 1, t: 1}, {partialFilterExpression: {a: {$gt: 0}}, name: "partial"});
d.c.createIndex({b: 1, a: 1}, {collation: {locale: "fr"}, name: "collated"});
d.c.createIndex({a: 1, n: 1}, {hidden: true, name: "hidden"});
d.c.createIndex({t: 1, a: 1}, {v: 1, name: "v1"});
d.c.createIndex({a: 2.5}, {name: "fractional"});
d.c.createIndex({b: -1.0, "n.m": 1e+21}, {name: "big_double"});
d.c.createIndex({ts: NumberDecimal("-1")}, {name: "decimal_key"});
d.c.createIndex({t: NumberDecimal("1.50")}, {name: "decimal_frac"});
d.c.createIndex({"n.m": NumberDecimal("1E+3")}, {name: "decimal_exp"});
d.c.createIndex({b: 1, t: -1}, {unique: 1, name: "unique_int"});
d.c.createIndex({b: 1, ts: -1}, {unique: false, sparse: 1, name: "sparse_int"});
