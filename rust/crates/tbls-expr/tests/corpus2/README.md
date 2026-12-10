# corpus2

Differential cases for `tests/corpus2.rs`, one JSON object per line:

    {"when": "<expression>", "ok": true|false}            Go returned a bool
    {"when": "...", "err": "<Go error text>"}             Go returned an error
    {"when": "...", "alts": ["T", "F", "E<error>"]}       Go's answer varies between runs (map order)
    {"when": "...", "go_compile_panic": true}             Go panicked; Rust must answer Unsupported

All expected values come from Go 1.27 running `cmdutil.IsAllowedToExecute`
(expr-lang/expr v1.17.8) through a small probe program: it reads
expressions from stdin, evaluates each with the same env as `ENV` in
`tests/corpus2.rs`, with `TZ=America/New_York` and `now()` fixed to
2026-03-08T06:59:59.123456789Z (by replacing the `now` builtin's clock), and
prints the outcome. Cases whose outcome differed across 400 repeated runs
were recorded with every outcome seen, as `alts`.

To regenerate or extend: write expressions, run them through such a probe
(Go programs belong in a scratch directory, not in this repository), and
compare with `cargo run --release --example eval_lines -- ENV.json --tz
America/New_York --now 1772953199.123456789`, which reads one JSON string
(the expression) per stdin line, with ENV.json holding the `ENV` object, and
prints Rust's outcome per line.

`builtins.jsonl` and `numbers.jsonl` contain `**` with fractional exponents,
which follow Go's amd64 assembly; they run only on x86_64.
