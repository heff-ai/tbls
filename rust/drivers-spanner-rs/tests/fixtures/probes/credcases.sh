#!/bin/bash
# runs compare.py for credential cases without the emulator
cd /tmp/claude-0/s/471792556918/scratchpad/probes/drivers-spanner-rs
run() { echo "== $1"; shift; env -u SPANNER_EMULATOR_HOST -u GOOGLE_APPLICATION_CREDENTIALS -u GOOGLE_APPLICATION_CREDENTIALS_JSON HOME=$PWD/home-empty "$@"; }
run missing-file GOOGLE_APPLICATION_CREDENTIALS=/nonexistent/x.json python3 compare.py spanner://p/i/d
run dsn-creds python3 compare.py "spanner://p/i/d?creds=/nonexistent/y.json" "spanner://p/i/d?credentials=/no/z.json" "spanner://p/i/d?google_application_credentials=/no/w.json"
run gacjson-bad GOOGLE_APPLICATION_CREDENTIALS_JSON='{"type":"authorized_user"}' python3 compare.py spanner://p/i/d
run gacjson-garbage GOOGLE_APPLICATION_CREDENTIALS_JSON='nope' python3 compare.py spanner://p/i/d
run gacjson-invalid-db GOOGLE_APPLICATION_CREDENTIALS_JSON='nope' python3 compare.py "spanner://p/i/" "spanner:///i/d"
run missing-file-invalid-db GOOGLE_APPLICATION_CREDENTIALS=/nonexistent/x.json python3 compare.py "spanner://p/i/" "spanner://p//d"
run imp-bad-lifetime GOOGLE_IMPERSONATE_SERVICE_ACCOUNT=sa@p.iam.gserviceaccount.com GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME=xyz python3 compare.py spanner://p/i/d
run empty-file GOOGLE_APPLICATION_CREDENTIALS=/dev/null python3 compare.py spanner://p/i/d
run dir GOOGLE_APPLICATION_CREDENTIALS=/tmp python3 compare.py spanner://p/i/d
