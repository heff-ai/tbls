// A view: listIndexes on it fails (Go returns the server error).
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_views?authSource=admin
var d = db.getSiblingDB('tblsm_views');
d.base.insertOne({_id: 1, a: 1});
d.createView("v", "base", [{$project: {a: 1}}]);
