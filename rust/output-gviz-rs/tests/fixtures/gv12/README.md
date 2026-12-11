# go-graphviz errors after an image (ADR-018)

`<case>.dot` is the DOT Go's `tbls out -t dot` wrote for a SQLite database whose names hold
bytes that are not UTF-8 (`../generator/gv12_mk.py.txt`, `gv12_dbs.py.txt`: hand-made cases
`lone`, `child`, `parent`, `two`, `dflt`, `e1`..`e10`, 40 random schemas `r00`..`r39` with
seed 20261211, and `bytes8`/`utf16le` of `drivers-sqlite-rs/tests/probes/bytes_dbs.py`), or a
hand-edited DOT with an empty HTML text element (`empty1`..`empty4`). `<case>.err` is what Go's
`tbls out -t svg` printed after the SVG (the `aglasterr()` text and `Println`'s newline),
empty when it succeeded; for `empty*` the go-graphviz probe's `Close` error (same text,
`../generator/emptyelem_main.go.txt` with one file per process). Checked by `tests/gv12.rs`.
