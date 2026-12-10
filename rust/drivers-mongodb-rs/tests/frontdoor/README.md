# Front-door harness (MongoDB TLS, X.509, replica sets)

    cd rust/drivers-mongodb-rs
    sh tests/frontdoor/setup.sh            # containers tblsfd-mongo-tls (27130), tblsfd-mongo-rs (27141-27143)
    python3 tests/frontdoor/run.py [results.json] [-j 2] [--only dsn,...]
    sh tests/frontdoor/setup.sh stop

Go `./tbls` vs the Rust front door on real mongod 4.4.18 servers; the DSNs are those of
`../fixtures/live/dsns.txt` moved to these ports, plus four more. Field types are the same in
every document of a collection and `sampleSize` covers all documents: otherwise `$sample`'s
random order makes Go's own output vary between runs.

`aws.py`: the MONGODB-AWS cases of `tests/fixtures/aws/cases.json` through the front door vs
Go `./tbls` on the scripted servers (2026-12-10: 131 cases, 129 identical, 2 declined
(`web_string_expiration`, `adv_ecs_short_body`: the front door then ran the original, whose
output matched; only the request logs show the port's attempt), 0 different).
