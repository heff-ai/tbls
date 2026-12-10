#!/bin/sh
# Regenerates src/tables.rs and tests/golden/*.txt from Go 1.27.3's syscall sources.
# Usage: probes/gen.sh <GOROOT> <scratch dir>   (run from the crate root)
# The per-OS tables are build-tag-free copies of the `errors`/`signals` arrays and Errno
# constants of zerrors_{linux,darwin}_{amd64,arm64}.go, zerrors_windows.go and
# types_windows.go, compiled for linux into one program (gen_tables.go.txt) that prints the
# Rust tables and, with Go's own Errno.Error()/Signal.String() logic, the golden files.
set -eu
GOROOT_SRC="$1/src/syscall"
OUT="$2"
CRATE="$(pwd)"
mkdir -p "$OUT"
cd "$OUT"
cat > go.mod <<'MOD'
module gosysgen

go 1.27
MOD
{
  echo "package main"
  echo
  for oa in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
    f="$GOROOT_SRC/zerrors_$oa.go"
    sed -n '/^var errors = \[\.\.\.\]string{/,/^}/p' "$f" | sed "s/^var errors = /var errors_$oa = /"
    sed -n '/^var signals = \[\.\.\.\]string{/,/^}/p' "$f" | sed "s/^var signals = /var signals_$oa = /"
    # Errno constants: NAME = Errno(0x..)
    echo "var errnoNames_$oa = []nameVal{"
    grep -E '^\s+E[A-Z0-9]+\s+= Errno\(0x[0-9a-f]+\)' "$f" | sed -E 's/^\s+(E[A-Z0-9]+)\s+= Errno\((0x[0-9a-f]+)\)/\t{"\1", \2},/'
    echo "}"
  done
} > tables_unix.go
# Windows: the invented errno block (constants + errors array), renamed into this package.
{
  echo "package main"
  echo
  echo "type Errno uintptr"
  echo "const ERROR_FILE_NOT_FOUND Errno = 2"
  echo "const ERROR_PATH_NOT_FOUND Errno = 3"
  sed -n '/^\/\/ Go names for Windows errors./,$p' "$GOROOT_SRC/zerrors_windows.go" | sed 's/^var errors = /var errors_windows = /'
  echo "var errnoNames_windows = []nameVal{"
  echo '	{"ENOENT", uint64(ENOENT)},'
  echo '	{"ENOTDIR", uint64(ENOTDIR)},'
  sed -n '/^\/\/ Invented values/,/^)/p' "$GOROOT_SRC/zerrors_windows.go" | grep -oE '^\s+E[A-Z0-9]+' | sed -E 's/^\s+(E[A-Z0-9]+)/\t{"\1", uint64(\1)},/'
  echo "}"
  echo "type Signal int"
  sed -n '/^var signals = \[\.\.\.\]string{/,/^}/p' "$GOROOT_SRC/types_windows.go" | sed 's/^var signals = /var signals_windows = /'
} > tables_win.go
cp "$CRATE/probes/gen_tables.go.txt" main.go
go run . "$CRATE"
cd "$CRATE" && cargo fmt
