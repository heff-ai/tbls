#!/bin/bash
# Timed phase: run after parity and all builds have finished.
cd /tmp/claude-0/s/471792556918/scratchpad/bench
while pgrep -f "bench.py parity" >/dev/null; do sleep 10; done
# cold already measured
python3 scripts/bench.py time startup small-json
for d in postgres mysql sqlite mssql clickhouse mongo dynamodb; do python3 scripts/bench.py time small-$d; done
python3 scripts/bench.py time medium-json medium-postgres
python3 scripts/bench.py time large-json large-postgres
python3 scripts/bench.py lto
echo ALL DONE
