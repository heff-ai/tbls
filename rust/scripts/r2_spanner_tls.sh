#!/bin/sh
# R2: Go ./tbls vs the front door for Spanner through an HTTPS_PROXY CONNECT tunnel to a Go TLS
# server in front of the emulator. With only ECDHE-RSA-AES128-SHA both fail alike (grpc-go's
# credentials.NewTLS offers only HTTP/2-permitted suites, so the port makes no ADR-031 retry);
# with an AEAD suite both succeed with identical output.
# Setup (scratch R2_DIR, see r2_tls_fallback.py for the probes and certificates): an emulator
# on 127.0.0.1:19110 prepared with drivers-spanner-rs/tests/fixtures/emulator/setup.py, then
#   r2probe tlspipe -dir R2_DIR/r2certs -cert server -target 127.0.0.1:19110 -alpn h2 \
#     [-suites c013|c02f] > R2_DIR/pipe.log &
#   r2probe connectproxy -to <pipe address> > R2_DIR/proxy.log &
# and R2_DIR/sa.json, a service account key generated at run time (never in the repository).
# Run: R2_DIR=... sh rust/scripts/r2_spanner_tls.sh (2026-12-13: CBC-only identical
# DeadlineExceeded, no successful handshake from either; AEAD identical output).
S=${R2_DIR:?}
PROXY=$(head -1 "$S/proxy.log" | awk '{print $2}')
mkdir -p "$S/cwd"
cd "$S/cwd" || exit 1
for b in /home/user/tbls/tbls /home/user/tbls/rust/app/target/debug/tbls; do
  n=$(basename "$(dirname "$b")")
  before=$(grep -c ACCEPT "$S/pipe.log")
  env -u SPANNER_EMULATOR_HOST HTTPS_PROXY="http://$PROXY" https_proxy= NO_PROXY= no_proxy= \
    SSL_CERT_FILE="$S/r2certs/ca.pem" GOOGLE_APPLICATION_CREDENTIALS="$S/sa.json" \
    timeout 120 "$b" out "${1:-spanner://test-project/test-instance/main}" -t json \
    > "$S/out.$n" 2> "$S/err.$n"
  echo "$b exit=$? accepts=$(( $(grep -c ACCEPT "$S/pipe.log") - before ))"
done
cmp "$S/out.tbls" "$S/out.debug" && cmp "$S/err.tbls" "$S/err.debug" && echo IDENTICAL
