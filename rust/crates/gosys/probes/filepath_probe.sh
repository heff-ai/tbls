#!/bin/sh
# Runs the filepath probe: probes/filepath_probe.sh <GOROOT> <scratch dir> <n> <seed> > corpus.jsonl
set -eu
GOROOT_DIR="$1"; OUT="$2"; N="$3"; SEED="$4"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT"
python3 "$HERE/mkwinpath.py" "$GOROOT_DIR" "$OUT"
printf 'module gosysfp\n\ngo 1.27\n' > "$OUT/go.mod"
cp "$HERE/filepath_probe.go.txt" "$OUT/main.go"
# Every string literal of Go's path/filepath tests (Go syntax, one per line).
python3 - "$GOROOT_DIR/src/path/filepath/path_test.go" > "$OUT/lits.txt" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
for m in re.finditer(r'`[^`\n]*`|"(?:[^"\\\n]|\\.)*"', src):
    print(m.group(0))
PY
cd "$OUT" && go run . "$N" "$SEED" < lits.txt
