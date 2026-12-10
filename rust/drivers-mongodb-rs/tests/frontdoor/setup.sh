#!/bin/sh
# Containers for the front-door harness (run.py), from the crate directory:
#   sh tests/frontdoor/setup.sh          # start
#   sh tests/frontdoor/setup.sh stop     # remove them
# Field types are the same in every document of a collection: with $sample's random order
# Go's inferred type of a mixed field is random. Same setup as tests/fixtures/live/setup.sh under other names and ports (the live suite's
# containers can run at the same time):
# tblsfd-mongo-tls: mongo:4.4.18, TLS required (tests/fixtures/tls/server.pem, CA ca.pem) on
#   27130, root mongoadmin/secret, X.509 users for client.pem and clientec.pem, db tblsm_tls.
# tblsfd-mongo-rs: replica set rs0 of three mongod (27141 primary dc=east, 27142 secondary
#   dc=west, 27143 arbiter), db tblsm_rs.
set -e
docker rm -f tblsfd-mongo-tls tblsfd-mongo-rs >/dev/null 2>&1 || true
[ "$1" = stop ] && exit 0
T="$(pwd)/tests/fixtures/tls"
docker run -d --name tblsfd-mongo-tls -p 27130:27130 -v "$T":/certs:ro \
  -e MONGO_INITDB_ROOT_USERNAME=mongoadmin -e MONGO_INITDB_ROOT_PASSWORD=secret mongo:4.4.18 \
  mongod --port 27130 --bind_ip_all --tlsMode requireTLS --tlsCertificateKeyFile /certs/server.pem \
  --tlsCAFile /certs/ca.pem --tlsAllowConnectionsWithoutCertificates --wiredTigerCacheSizeGB 0.25 >/dev/null
docker run -d --name tblsfd-mongo-rs -p 27141-27143:27141-27143 --entrypoint bash mongo:4.4.18 -c \
  'for p in 27141 27142 27143; do mkdir -p /d$p; mongod --replSet rs0 --port $p --bind_ip_all --dbpath /d$p --fork --logpath /d$p/log --oplogSize 50 --wiredTigerCacheSizeGB 0.25; done; tail -f /dev/null' >/dev/null
sleep 10
docker exec tblsfd-mongo-tls mongo --quiet --port 27130 --tls --tlsCAFile /certs/ca.pem \
  --tlsCertificateKeyFile /certs/client.pem -u mongoadmin -p secret --authenticationDatabase admin --eval '
db.getSiblingDB("$external").runCommand({createUser: "CN=tblsuser,OU=Clients,O=TblsTest,L=NYC,ST=NY,C=US", roles: [{role: "readAnyDatabase", db: "admin"}]});
db.getSiblingDB("$external").runCommand({createUser: "CN=ecuser,OU=Clients,O=TblsTest", roles: [{role: "readAnyDatabase", db: "admin"}]});
var t = db.getSiblingDB("tblsm_tls"); t.items.insert({_id: 1, name: "a", n: NumberLong(5)}); t.items.createIndex({name: 1}, {unique: true});
t.orders.insert([{_id: 1, item: 1, qty: 2.5, tags: ["x", "y"], ship: {city: "NYC", zip: "10001"}}, {_id: 2, item: 2, qty: 1.5, note: null}, {_id: 3, item: 3, qty: 3.0, at: new Date(0)}]);
t.orders.createIndex({item: 1, qty: -1});' >/dev/null
docker exec tblsfd-mongo-rs mongo --quiet --port 27141 --eval 'rs.initiate({_id:"rs0", members:[{_id:0, host:"localhost:27141", priority: 2, tags:{dc:"east"}}, {_id:1, host:"localhost:27142", tags:{dc:"west"}}, {_id:2, host:"localhost:27143", arbiterOnly: true}]})' >/dev/null
sleep 15
docker exec tblsfd-mongo-rs mongo --quiet --port 27141 --eval 'var t=db.getSiblingDB("tblsm_rs"); t.c.insert({_id:1, a:"x"}, {writeConcern:{w:2}}); t.c.createIndex({a:1}); t.d.insert([{_id: 1, b: true, c: [1, 2]}, {_id: 2, b: false}], {writeConcern:{w:2}});' >/dev/null
