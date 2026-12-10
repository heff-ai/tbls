#!/bin/bash
# Reproduce sample/snowflake with Go tbls (and with the Rust front door from the Rust analysis)
W=/tmp/claude-0/s/471792556918/scratchpad/sfwork/doc
CRATE=/home/user/tbls/rust/drivers-snowflake-rs
rm -rf $W; mkdir -p $W; cd $W
$CRATE/target/debug/examples/mock $CRATE/tests/fixtures/scenarios/tpch_json.json $W/port $W/log &
MP=$!
sleep 0.5
PORT=$(cat $W/port)
DSN="sf://tbls_user:secret@127.0.0.1:$PORT/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&protocol=http"
sed "s#docPath: sample/snowflake#docPath: $W/go_doc\ndsn: ${DSN//&/\\&}#" /home/user/tbls/testdata/snowflake_tpch_sf1.yml > go.yml
SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true /home/user/tbls/tbls doc -c go.yml > go.out 2>&1; echo "go doc exit $?"
# Rust analysis -> JSON -> Rust front door doc from json://
SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true $CRATE/target/debug/examples/analyze "$DSN" > rust_schema.json
sed "s#docPath: sample/snowflake#docPath: $W/rust_doc\ndsn: json://$W/rust_schema.json#" /home/user/tbls/testdata/snowflake_tpch_sf1.yml > rust.yml
/home/user/tbls/rust/app/target/debug/tbls doc -c rust.yml > rust.out 2>&1; echo "rust front door doc exit $?"
kill $MP
for f in /home/user/tbls/sample/snowflake/*.md; do
  b=$(basename $f)
  g=same; cmp -s $f go_doc/$b || g=DIFF
  r=same; cmp -s $f rust_doc/$b || r=DIFF
  echo "$b go:$g rust:$r"
done
