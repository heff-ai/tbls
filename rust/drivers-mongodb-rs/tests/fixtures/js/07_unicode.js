// Unicode, quotes and odd characters in collection, field and index names.
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_unicode?authSource=admin
// dsn: mongodb://mongoadmin:secret@localhost:27017/tblsm_unicode?authSource=admin&multipleFieldType=true
var d = db.getSiblingDB('tblsm_unicode');
var c = d.getCollection("日本語 コレクション");
var o = {_id: 1, "名前": "x", "emoji😀": 1, "quote\"d": 2, "back\\slash": 3, "new\nline": 4, "<html>&": 5, "tab\t": 6, " lead": 8};
o["sep" + String.fromCharCode(0x2028)] = 7;
c.insertOne(o);
c.createIndex({"名前": 1, "quote\"d": -1}, {name: "名前_idx"});
c.createIndex({"<html>&": "text"}, {name: "html", default_language: "none"});
var q = d.getCollection("a.b \"c\" 'd'");
q.insertOne({_id: 1, "Z": 1, "a": 1, "B": 1, "_": 1, "é": 1, "e": 1});
