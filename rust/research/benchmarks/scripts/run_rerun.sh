#!/bin/bash
cd /tmp/claude-0/s/471792556918/scratchpad/bench
while ! grep -q "ALL DONE" logs/timing.log; do sleep 10; done
IDS=$(python3 scripts/bench.py list | awk '{print $1}' | grep -E '^(small|medium)-.*\.(diff|ls)$')
python3 scripts/bench.py time $IDS
echo TIMING-RERUN DONE
python3 scripts/bench.py parity $(python3 scripts/bench.py list | awk '{print $1}' | grep -E '\.(diff|ls)$|^large-postgres\.|^small-json\.out-yaml$')
echo ALL RERUN DONE
