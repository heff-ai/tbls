// Users defined on tblsm_auth (dropped with dropAllUsersFromDatabase at teardown): escaped
// passwords, special user names (SCRAM escaping), SCRAM-SHA-1-only users (negotiation),
// a non-ASCII password, and a user without rights on another database.
// dsn: mongodb://tblsm_u1:p%40ss%3Aw%2Frd@localhost:27017/tblsm_auth
// dsn: mongodb://tblsm_u1:p%40ss%3Aw%2Frd@localhost:27017/tblsm_auth?authMechanism=SCRAM-SHA-1
// dsn: mongodb://tblsm_sha1:secret@localhost:27017/tblsm_auth
// dsn: mongodb://tblsm%3Du%2C3:secret@localhost:27017/tblsm_auth
// dsn: mongodb://tblsm_u4:p%C3%A4ssw%C3%B6rd@localhost:27017/tblsm_auth?authMechanism=SCRAM-SHA-1
// dsn: mongodb://tblsm_u4:p%C3%A4ssw%C3%B6rd@localhost:27017/tblsm_auth
// dsn: mongodb://tblsm_u1:p%40ss%3Aw%2Frd@localhost:27017/test?authSource=tblsm_auth
// dsn: mongodb://tblsm_sha1:wrong@localhost:27017/tblsm_auth
var d = db.getSiblingDB('tblsm_auth');
d.createUser({user: "tblsm_u1", pwd: "p@ss:w/rd", roles: [{role: "read", db: "tblsm_auth"}]});
d.createUser({user: "tblsm_sha1", pwd: "secret", roles: [{role: "read", db: "tblsm_auth"}], mechanisms: ["SCRAM-SHA-1"]});
d.createUser({user: "tblsm=u,3", pwd: "secret", roles: [{role: "read", db: "tblsm_auth"}]});
d.createUser({user: "tblsm_u4", pwd: "pässwörd", roles: [{role: "read", db: "tblsm_auth"}]});
d.things.insertOne({_id: 1, name: "x"});
