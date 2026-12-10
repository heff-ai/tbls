#!/bin/bash
D=/tmp/claude-0/s/471792556918/scratchpad/sfwork/tls
CRATE=/home/user/tbls/rust/drivers-snowflake-rs
cd $D; rm -f port log
$CRATE/target/debug/examples/mock $CRATE/tests/fixtures/scenarios/tpch_arrow.json $D/port $D/log &
MP=$!; sleep 0.5; PORT=$(cat port)
python3 tlsproxy.py 18443 $PORT & TP=$!; sleep 0.5
for host in localhost 127.0.0.1; do
DSN="sf://tbls_user:secret@$host:18443/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount"
SSL_CERT_FILE=$D/ca.pem SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true /tmp/claude-0/s/471792556918/scratchpad/probes/drivers-snowflake-rs/probe analyze "$DSN" > go_$host.json 2>go_$host.err
python3 -c "import json;d=json.load(open('go_$host.json'))[0];print(d['error'] or d['json'],end='')" > go_$host.txt
SSL_CERT_FILE=$D/ca.pem SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true $CRATE/target/debug/examples/analyze "$DSN" > rust_$host.txt 2>rust_$host.err
cmp go_$host.txt rust_$host.txt && echo "https $host: identical ($(wc -c < go_$host.txt) bytes)"
done
# untrusted CA: both must fail with Go's x509 text
DSN="sf://tbls_user:secret@localhost:18443/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&loginTimeout=1"
SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true /tmp/claude-0/s/471792556918/scratchpad/probes/drivers-snowflake-rs/probe analyze "$DSN" 2>/dev/null | python3 -c "import json,sys;print('GO:  ',json.load(sys.stdin)[0]['error'])"
SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true $CRATE/target/debug/examples/analyze "$DSN" 2>/dev/null | sed 's/^/RUST: /'
kill $MP $TP
