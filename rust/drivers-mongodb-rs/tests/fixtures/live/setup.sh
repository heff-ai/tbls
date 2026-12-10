#!/bin/sh
# Containers for tests/live.rs (TBLS_LIVE_TOPOLOGY=1), from the crate directory:
#   sh tests/fixtures/live/setup.sh
# tblsm-tls: mongo:4.4.18 with TLS required (tests/fixtures/tls/server.pem, CA ca.pem), root user
#   mongoadmin/secret, X.509 users for client.pem and clientec.pem, database tblsm_tls.
# tblsm-rs: a replica set rs0 of three mongod (27041 primary dc=east, 27042 secondary dc=west,
#   27043 arbiter), database tblsm_rs.
set -e
T="$(pwd)/tests/fixtures/tls"
docker rm -f tblsm-tls tblsm-rs >/dev/null 2>&1 || true
docker run -d --name tblsm-tls -p 27030:27030 -v "$T":/certs:ro \
  -e MONGO_INITDB_ROOT_USERNAME=mongoadmin -e MONGO_INITDB_ROOT_PASSWORD=secret mongo:4.4.18 \
  mongod --port 27030 --bind_ip_all --tlsMode requireTLS --tlsCertificateKeyFile /certs/server.pem \
  --tlsCAFile /certs/ca.pem --tlsAllowConnectionsWithoutCertificates >/dev/null
docker run -d --name tblsm-rs -p 27041-27043:27041-27043 --entrypoint bash mongo:4.4.18 -c \
  'for p in 27041 27042 27043; do mkdir -p /d$p; mongod --replSet rs0 --port $p --bind_ip_all --dbpath /d$p --fork --logpath /d$p/log --oplogSize 50 --wiredTigerCacheSizeGB 0.25; done; tail -f /dev/null' >/dev/null
sleep 10
docker exec tblsm-tls mongo --quiet --port 27030 --tls --tlsCAFile /certs/ca.pem \
  --tlsCertificateKeyFile /certs/client.pem -u mongoadmin -p secret --authenticationDatabase admin --eval '
db.getSiblingDB("$external").runCommand({createUser: "CN=tblsuser,OU=Clients,O=TblsTest,L=NYC,ST=NY,C=US", roles: [{role: "readAnyDatabase", db: "admin"}]});
db.getSiblingDB("$external").runCommand({createUser: "CN=ecuser,OU=Clients,O=TblsTest", roles: [{role: "readAnyDatabase", db: "admin"}]});
var t = db.getSiblingDB("tblsm_tls"); t.items.insert({_id: 1, name: "a", n: NumberLong(5)}); t.items.createIndex({name: 1}, {unique: true});' >/dev/null
docker exec tblsm-rs mongo --quiet --port 27041 --eval 'rs.initiate({_id:"rs0", members:[{_id:0, host:"localhost:27041", priority: 2, tags:{dc:"east"}}, {_id:1, host:"localhost:27042", tags:{dc:"west"}}, {_id:2, host:"localhost:27043", arbiterOnly: true}]})' >/dev/null
sleep 15
docker exec tblsm-rs mongo --quiet --port 27041 --eval 'var t=db.getSiblingDB("tblsm_rs"); t.c.insert({_id:1, a:"x"}, {writeConcern:{w:2}}); t.c.createIndex({a:1});' >/dev/null
