# github.com/expr-lang/expr (and expr/ast) — research for the tbls Rust port

All "Go:" results below were produced by a probe that copies `cmdutil/when.go` verbatim
(same `EnvPatcher`, same `expr.Compile(when, expr.Patch(&EnvPatcher{}), expr.AsBool(), expr.Env(whenEnv))`
+ `expr.Run`) against expr v1.17.8 from the module cache. The probe env was
`Env = {A:"a", N:"10", E:"", CI:"true", BR:"main", M:"Hello World"}`. "RS:" results come from the
same inputs run through `expr-lang` 2.1.0 with a custom `ContextProvider` that maps `$X` to `Env[X]`
(or `""` when X is missing). The tbls binary itself was also built and run for the CLI-level checks in section 2.9.

Paths: `$EXPR` = `/root/go/pkg/mod/github.com/expr-lang/expr@v1.17.8`,
`$EXPRRS` = `~/.cargo/registry/src/index.crates.io-*/expr-lang-2.1.0`.

## 1. Version pinned and call sites

- `go.mod:18` `github.com/expr-lang/expr v1.17.8` (go.sum:191-192). (`cel.dev/expr v0.25.2` at go.mod:52 is an unrelated indirect dependency. It is not used by tbls code.)
- Only importer: `cmdutil/when.go:8-9` (`expr`, `expr/ast`).
  - `cmdutil/when.go:16-26` `EnvPatcher.Visit`: every `*ast.IdentifierNode` whose value starts with `$`, except the literal `$env`, is replaced by `Env["<rest>"]` (a `MemberNode{Node: Ident "Env", Property: String rest}`) through `ast.Patch`.
  - `cmdutil/when.go:29-35` `WhenEnv{Env map[string]string}` built from `os.Environ()` (`envMap`, when.go:59-67: split on the first `=`; entries without `=` are skipped; a later duplicate key wins).
  - `cmdutil/when.go:37-57` `IsAllowedToExecute`: `""` gives true. Otherwise it calls `expr.Compile(..., Patch, AsBool, Env)` then `expr.Run`, wraps errors with `k1LoW/errors.WithStack` (`Error()` is the unchanged inner message: `k1!lo!w/errors@v1.2.1/errors.go:137-139`), and then runs a redundant `result.(bool)` check (message `expected bool, but got %T`).
- Callers (all use `if allow, err := cmdutil.IsAllowedToExecute(when); !allow || err != nil { if err != nil {return err}; return nil }`):
  - `cmd/doc.go:51`, `cmd/out.go:58`, `cmd/lint.go:42`, `cmd/diff.go:43`, `cmd/coverage.go:46` (flag `--when`, defined at doc.go:173, out.go:197, lint.go:118, diff.go:175, coverage.go:124)
  - `cmd/root.go:121` (root/plugin dispatch; `--when` is extracted by `cmdutil.PickOption` at root.go:119 because `DisableFlagParsing: true`).
- `when` is only a CLI flag. It is not read from `.tbls.yml`, and no config key `when:` exists in the Go source.
- Tests: `cmdutil/when_test.go:24-147` is the behavioral spec tbls owns. It covers the empty expression, `==`, `not in $env`, `in Env`, `$` inside a string literal, an unset var being `""`, `unexpected token EOF`, `expected bool, but got string|int`, and `unknown name NoneSuchVariable`.

## 2. Semantics tbls actually depends on

### 2.1 Variable model
- `$NAME` means `Env["NAME"]`, typed `string` (patcher when.go:16-26; `ast.Patch` keeps the original node location, `$EXPR/ast/node.go:28-31`).
- Missing key gives the Go zero value `""`, not nil, so `$MISSING == ""` is true and `$MISSING == nil` is false (map fetch returns `reflect.Zero(elem)` for a missing key, `$EXPR/vm/runtime/runtime.go:59-69`). Probe: `$MISSING == nil` gives false. `($MISSING ?? 'x') == 'x'` gives false.
- Identifier lexing: `$` and `_` are "alphabetic" and allowed anywhere in an identifier. Letters are any Unicode letter (`$EXPR/parser/utils/utils.go:28-34`, lexer `identifier` at `$EXPR/parser/lexer/state.go:129-155`). Consequences (Go):
  - `$A$B` is the single identifier `$A$B`, which becomes `Env["A$B"]` (gives `""`)
  - `$É == ''` is valid (Unicode identifier)
  - `$1 == ''` is true (`$1` is an identifier, `Env["1"]`); `$ == ''` is true (`Env[""]`)
  - `$if`, `$not`, `$in` are plain identifiers (keyword match is on the whole word, state.go:137-150)
  - `$A-B` parses as `$A - B` and fails with `unknown name B (1:4)`; `${A}` gives `unexpected token Bracket("{") (1:2)`
  - Env names containing `-`/`.` are only reachable as `Env['MY-VAR']`.
- Other names in scope: `Env` (the struct field, a `map[string]string`), `$env` (the whole `WhenEnv` struct; `$EXPR/checker/checker.go:255-257`, compiler.go:305) and all expr builtins (`len`, `upper`, `lower`, `trim`, `int`, `float`, `keys`, `now`, `duration`, `any`, `filter`, ...; checker.go:264-284). Probes:
  - `'TEST_ENV1' in $env` is false and `'Env' in $env` is true: `$env` has struct fields, not env vars.
  - `$env.A` gives the compile error `unknown name A (1:6)` (`checker.go:517-529`: member of `$env` is checked as a top-level ident without builtins).
  - `$env.Env.A == 'a'` is true.
- Unknown bare names are a compile error in strict mode: `unknown name %s` (`checker.go:285-287`) plus a location snippet. `TRUE`/`True` fail this way; only lower-case `true`/`false`/`nil` are literals.

### 2.2 Static type checking (compile time, the biggest behavioral surface)
- Every `$X` is statically a `string`, so mixed-type operators fail at compile time, even in branches that would be short-circuited:
  `invalid operation: %s (mismatched types %s and %s)` (`checker.go:508`). Probes:
  - `$CI == true` gives `invalid operation: == (mismatched types string and bool) (1:5)`
  - `$N == 10`, `$N > 5`, `$A == 1`, `1 == '1'` and `$N + 1` all give the mismatched-types error (no string/number coercion at all)
  - `false && $X == 1` gives an error at (1:13). Go type-checks the dead branch.
  - `true == 'a' == 'a'` gives an error (left-assoc: `(true=='a')`)
  - `$A == 'a' && $MISSING` gives `invalid operation: && (mismatched types bool and string) (1:11)`
  - `!$E` gives `invalid operation: ! (mismatched type string) (1:1)`. `not $BR == 'dev'` gives `invalid operation: not (mismatched type string) (1:1)` because unary `not`/`!` (precedence 50) binds tighter than `==` (20) (`$EXPR/parser/operator/operator.go:32-37,39-60`).
  - `$A.B` gives `type string has no field B (1:4)`, and `$A[0]` gives `type string[int] is undefined (1:3)` (checker.go:590-602). Slicing works: `$A[0:1] == 'a'` is true.
  - `"a" in "abc"` gives `invalid operation: in (mismatched types string and string)`. `in` works only on arrays and maps; use `contains` for substrings.
- Coercion is explicit only: `int($N) > 5` is true and `float($N) > 5.5` is true. `int` uses `strconv.Atoi` and `float` uses `strconv.ParseFloat` (`$EXPR/builtin/lib.go:154-193,195-230`). On failure they panic with `invalid operation: int(<value>)` / `float(<value>)` (the value is printed, not the type). `int(' 10')` fails, `int('+10')` is 10, `float('1e3')`/`float('inf')`/`float('NaN')` are accepted.

### 2.3 Result truthiness (`expr.AsBool()`)
- `AsBool` sets `Expect=Bool, ExpectAny=true` (`$EXPR/expr.go:81-86`). At check time, a known non-bool type is rejected without a location:
  `expected bool, but got <nature>` (`checker.go:139-155`). This produces `expected bool, but got string` / `int` / `unknown` (for `nil`).
  Note `7 // 2 == 3` gives `expected bool, but got int`, because `//` starts a comment (`state.go:190-199`).
- If the type is unknown (ternary with mixed branches, `$env`), it compiles, and the compiler appends `OpCast 3` (`$EXPR/compiler/compiler.go:48-58`). At runtime `runtime.ToBool` (`$EXPR/vm/runtime/runtime.go:416-426`) treats nil as **false** with no error. Any other non-bool panics with `invalid operation: bool(%T)`. Probes:
  - `$A == 'b' ? true : 'x'` gives a runtime error `invalid operation: bool(string) (1:1)` + snippet
  - `$A == 'a' ? nil : true` gives **false** (no error)
  - `$env` gives `invalid operation: bool(*main.WhenEnv) (1:1)` (in tbls this reads `*cmdutil.WhenEnv`)
- The tbls-side `expected bool, but got %T` (when.go:52-55) is effectively unreachable, because AsBool's cast guarantees a bool or an error.
- A false result makes tbls return nil, so the command does nothing and exits 0 with no output.

### 2.4 Operators and precedence (`$EXPR/parser/operator/operator.go:32-60`)
- `or`/`||` (10) < `and`/`&&` (15) < `== != < > <= >= in matches contains startsWith endsWith` (20) < `..` (25) < `+ -` (30) < `* / %` (60) < `** ^` (higher, right-assoc). Unary `not`/`!` is 50 and unary `-`/`+` is 90.
- `not` before `in|contains|matches|startsWith|endsWith` is a negated infix (`AllowedNegateSuffix`, operator.go:23-30; lexer `not` state.go:157+). `'X' not in $env`, `$A not contains 'b'`, `$A not startsWith 'b'`, `$M not matches 'x'` all work.
- `&&`/`||` short-circuit at runtime (`vm.go:193-207`): `$A == 'b' && int($A) > 0` is false, with no error.
- Strings: `==`/`<` compare Go strings bytewise (`$EXPR/vm/runtime/helpers[generated].go:675-679`; Less at :702). `'b' > 'B'` is true and `'é' > 'z'` is true.
- `contains`/`startsWith`/`endsWith` use `strings.Contains/HasPrefix/HasSuffix` (`$EXPR/vm/vm.go:335-360`). `$A contains ''` is true.
- `matches` uses Go `regexp` (RE2, `\d`/`\w`/`\b` are ASCII-only). A constant pattern is compiled at check time (`checker.go:463`, compiler.go:569), so `$M matches '('` gives a compile error `error parsing regexp: missing closing ): `(` (1:4)`. Probe: `'٣' matches '^\d$'` is **false** in Go.
- `+` on strings concatenates (`$A + $BR == 'amain'`). `/` is float division (`10 / 4 == 2.5`; `1 / 0 > 0` is true via +Inf). `1 % 0` is constant-folded into a compile error `integer divide by zero (1:3)` (`$EXPR/optimizer/fold.go:179`).
- `len` counts runes (`$EXPR/builtin/lib.go:14-20`): `len('é') == 1`.
- Also accepted: `and/or/not` keywords, `? :`, `if c {a} else {b}`, `??`, `let x = ...; expr`, a trailing `;`, `//` and `/* */` comments, `1_000`, `0x10`, `1e3`, `.5`, `1..3`, array/map literals, predicates (`any([...], # == $A)`). `#` alone is a predicate pointer, so `$A == 'a' # c` gives `unexpected token Operator("#") (1:11)`.

### 2.5 String literals (`$EXPR/parser/lexer/state.go:19-35`, unescape `$EXPR/parser/lexer/utils.go:15-56,110-258`)
- `'...'` and `"..."` are equivalent. Go-style escapes: `\a \b \f \n \r \t \v \\ \' \" \` \?`, `\xHH`, `\uHHHH`, `\u{...}`, `\UHHHHHHHH`, octal `\NNN`. An unknown escape gives `invalid char escape (1:9)`.
- `` `raw` `` strings take no escapes: `` `raw\n` == 'raw\\n' `` is true.
- `'it''s'` is not SQL doubling: `unexpected token String("s") (1:5)`. An unterminated string gives `literal not terminated (1:5)`.
- `$` inside a string literal is not patched (when_test.go:76-84).

### 2.6 Error message format (what tbls prints)
- Located errors: `file.Error.format` gives `"%s (%d:%d)%s"` = message, line, **1-based column in runes**, then snippet `"\n | <source line, tabs replaced by a space>\n | <column dots>^"` (`$EXPR/file/error.go:17-90`). When the snippet is empty (position on an empty line) only the message is printed.
- Parser errors: `unexpected token <Kind>(<%#v value>)` or `unexpected token EOF` (`$EXPR/parser/parser.go:79,194,256,546`; token formatting `$EXPR/parser/lexer/token.go:27-32`). Examples:
  - `($TEST_ENV1 == "Missing parentheses"` gives `unexpected token EOF (1:36)` (column = rune index of EOF, i.e. len(source) when the error is at end)
  - `$A ==` gives `unexpected token EOF (1:5)`
  - `$A == 'a' @` gives `unrecognized character: U+0040 '@' (1:11)`
- Runtime errors: a panic is recovered and located at the current instruction (`$EXPR/vm/vm.go:56-69`). Example: `$A == 'a' && int($A) > 0` gives `invalid operation: int(a) (1:14)` + snippet.
- `AsBool` mismatch errors have **no** location or snippet (plain `fmt.Errorf`, checker.go:148/152).

### 2.7 Env construction
- `envMap` iterates `os.Environ()` (all entries, including duplicates; a later one wins). Values are raw bytes (Go strings may be non-UTF-8).

### 2.8 Probe matrix (selected; captured from the Go probe)
| when | Go result |
|---|---|
| `$A == 'a'` / `$A == "a"` | true |
| `$MISSING == ""` | true |
| `$CI` | error `expected bool, but got string` |
| `$CI == true` | error `invalid operation: == (mismatched types string and bool) (1:5)\n \| $CI == true\n \| ....^` |
| `$N == 10` | error (mismatched string and int) |
| `int($N) > 5` | true |
| `$N > '5'` | false (string compare) |
| `'A' in Env` | true |
| `'A' in $env` | false |
| `$A in ['a','b']` | true |
| `$M startsWith 'Hello'` | true |
| `$M matches '^H.*d$'` | true |
| `!($BR == 'dev')` / `not ($BR == 'dev')` | true |
| `not $BR == 'dev'` | error `invalid operation: not (mismatched type string) (1:1)` |
| `nil` | error `expected bool, but got unknown` |
| `$A == 'a' ? nil : true` | false |
| `$A == 'a' // c` | true |
| `123` | error `expected bool, but got int` |

### 2.9 CLI-level behavior (built tbls binary)
- `tbls doc --when "$CI == 'x'" -c /nonexistent` exits 0 with no output. `--when` is evaluated **before** config loading.
- `tbls doc --when "123"` prints `expected bool, but got int` to **stdout** (`printError` uses `fmt.Println`, cmd/root.go:294-302) and exits 1.
- Multi-line located errors are printed verbatim, for example:
  ```
  unexpected token EOF (1:3)
   | ($A
   | ..^
  ```
- `DEBUG=1` adds a Go stack trace after the message (root.go:297-298). This output is not portable and should be treated as out of scope.
- The root command accepts `--when X` and `--when=X` via PickOption (root.go:119). `tbls --when false doc` exits 0 silently.

## 3. Candidate Rust crates

| crate | version checked | fit | verdict |
|---|---|---|---|
| **custom lexer+Pratt parser+checker** (port of the expr subset) | n/a | **good** (only option that can match byte-for-byte) | **recommended** |
| `expr-lang` (jdx/expr.rs) | 2.1.0 | partial | usable only as a reference, or as an evaluator behind a custom front-end |
| `cel` (cel-rust) | 0.16.1 | none | different language |
| `rhai` | 1.27.0 | none | different language |
| `evalexpr` | 14.0.0 | none | different language |

### 3.1 `expr-lang` 2.1.0 (https://github.com/jdx/expr.rs, docs.rs/expr-lang): partial
What matches: the core happy path matches. `==`, `!=`, `in` (array/map), `startsWith`/`endsWith`/`contains`, `matches`, `and/or/&&/||/!`, `not (...)`, `?:`, `??`, `let`, `upper/lower/trim/len` (rune count), `int/float` failure messages (`invalid operation: int(a)`), `$env` as a special identifier (`$EXPRRS/src/eval.rs:171-184`), and `'Env' in $env` all agree. `$X` can be mapped to `Env[X]` with a custom `ContextProvider` (`$EXPRRS/src/context.rs:31-43`).

Traps and differences (Go result vs RS result, from probes):
1. **No static type checking** (README.md:13). Every compile-time type error becomes `false` or a runtime error with a different message:
   - `$CI == true`: Go error vs RS `false`
   - `$N == 10`: Go error vs RS `false`
   - `1 == '1'`: Go error vs RS `false`
   - `false && $X == 1`: Go error vs RS `false`
   - `$N > 5`: Go `invalid operation: > (mismatched types string and int) (1:4)…` vs RS `Invalid operands for operator >`
   - `!$E`: Go `invalid operation: ! (mismatched type string) (1:1)…` vs RS `Invalid operand for operator !`
2. **No AsBool**: non-bool results are returned as values.
   - `$CI`, `"String literal expression"`, `123`, `$A ?? 'x'`: Go `expected bool, but got string/int` vs RS a String or Integer value
   - `nil`: Go error vs RS Nil
   - `$A == 'b' ? true : 'x'`: Go runtime error vs RS `"x"`
   - The caller must add the check, and it can only be a runtime check (the type is unknown statically).
3. **String escapes are wrong**: naive chained `replace` (`$EXPRRS/src/value.rs:539-546`). Only `\\ \n \r \t \"` are handled, in sequence:
   - `'it\'s'` gives `it\'s` (Go: `it's`)
   - `'aé'` gives the literal backslash-u text (Go: `aé`)
   - `'raw\\n'` gives `raw<newline>` (Go: `raw\n`). This is a double-unescape bug.
   - `"\x41"` gives a parse error (Go: `A`)
   - `'\z'` gives a pest error (Go: `invalid char escape (1:9)…`)
4. **Identifier grammar is ASCII and `$` is allowed only at the start** (`$EXPRRS/src/expr.pest:74`):
   - `$A$B == ''`, `$É == ''`: Go true vs RS parse error
   - `A$`: Go `unknown name A$` vs RS parse error
5. **Missing map key is Nil, not `""`**: `Env.MISSING == ''` and `Env['MISSING'] == ''` give Go true vs RS **false**. Inversely, `$env.MISSING == nil` gives a Go compile error vs RS true.
6. **`$env.X` member access is not checked**: `$env.A == 'a'` gives a Go compile error `unknown name A (1:6)` vs RS false.
7. **Negated infix only for `in`** (`not_in_op`, expr.pest:72): `$A not contains 'b'`, `$A not startsWith 'b'`, `$M not matches 'x'` give Go true vs RS parse error.
8. **Trailing `;` not accepted** (expr.pest:2-3): `'a' =='a' ;` gives Go true vs RS parse error.
9. **Unknown names are runtime errors, and only when evaluated** (`$EXPRRS/src/eval.rs:183`, `unknown variable: X`): `$A == NoneSuchVariable` gives Go `unknown name NoneSuchVariable (1:7)\n | …` vs RS `unknown variable: NoneSuchVariable`. The `when_test.go` substring check still passes on the name, but the replay text differs. `false && foo` is a Go error but RS false.
10. **Error format is pest's**, for example ` --> 1:11\n  |\n1 | ($A == 'a'\n  |           ^---\n  |\n  = expected pipe, …`. It differs completely from Go's `unexpected token EOF (1:10)\n | ($A == 'a'\n | .........^`. Note the column also differs (pest points one past the end).
11. **Regex Unicode classes**: the Rust `regex` crate makes `\d`/`\w`/`\b` Unicode-aware by default, while Go RE2 is ASCII. `'٣' matches '^\d$'` gives Go false vs RS **true**. Bad-regex messages also differ: Go `error parsing regexp: missing closing ): `(` (1:4)…` vs RS `regex parse error:\n    (\n    ^\nerror: unclosed group`.
12. **Regex compile timing**: Go fails at compile time for constant patterns even when short-circuited. RS fails only when evaluated.
13. Constant folding: `1 % 0 > 0` gives Go `integer divide by zero (1:3)…` (compile time, located) vs RS `integer divide by zero` (no location).
14. `7 // 2 == 3`: both treat `//` as a comment, but Go reports `expected bool, but got int` while RS returns Integer(7).
15. Non-UTF-8 env values: Go compares raw bytes, while a Rust `String` env would need `vars_os` + lossy conversion, so `==` can differ for non-UTF-8 values (edge case).

### 3.2 `cel` 0.16.1: none
- `$` is not an identifier character: `$A == 'a'` gives `Syntax error: token recognition error at: '$'`.
- No `and`/`or`/`not` keywords (`A == 'a' and true` gives `mismatched input 'and'`). `startsWith`/`matches` exist only as methods (`A.startsWith('a')`), not infix.
- Heterogeneous equality returns `false` (`A == 1` gives false), where Go returns a compile error.
- Error format is CEL's (`ERROR: <input>:1:1: …`).

Source: probe; CEL language definition https://github.com/google/cel-spec/blob/master/doc/langdef.md.

### 3.3 `rhai` 1.27.0: none
- `$` is a reserved symbol (`Syntax error: '$' is a reserved symbol (line 1, position 1)`). There is no `and`/`or`/`not`/`startsWith` infix (`Expecting ';' to terminate this statement`).
- `'x'` is a char literal: `'it''s'` gives `Invalid character`, and multi-character single-quoted strings are invalid.
- `A == 1` gives false (no type error).

Source: probe; https://rhai.rs/book/language/strings-chars.html.

### 3.4 `evalexpr` 14.0.0: none
- Single-quoted text is treated as an identifier: `$A == 'a'` gives `Variable identifier is not bound to anything by context: "'a'"`. Most tbls expressions use single quotes (when_test.go:44,53,63,72,82).
- No `and`/`or`/`in`/`startsWith`/`matches` infix (`… and …` gives `Tried to append a node to a leaf node.`).
- Unbound `$MISSING` is an error instead of `""`.
- `$N == 10` gives false (no type error).

Source: probe; https://docs.rs/evalexpr/14.0.0.

### Recommendation
Write a small dedicated module (`when.rs`) that ports expr's lexer (state.go/utils.go: identifier rules, Go escapes, comments, `not`-suffix handling), Pratt parser (operator.go table, `unexpected token` messages, `?:`, `??`, `if/else`, `let`, `;`, member and index access, slices, arrays, maps, calls), and a *tiny* checker. The checker is tractable because the environment is fixed: `$X`, `Env[...]`, and `Env.X` are `string`; `Env` is `map<string,string>`; `$env` is a struct with a single field `Env`; there are only a handful of builtins. Reproduce `file.Error` formatting exactly. Optionally use `expr-lang` 2.1.0 internally only for builtins not worth hand-porting. Do not expose its parser or its errors to users.

## 4. Port guidance
1. Empty `--when` means allowed. Evaluate `--when` **before** loading config, on every command that has it (doc/out/lint/diff/coverage/root plugin dispatch). A false result means: exit 0, print nothing.
2. Model the env as `HashMap<String, String>` from `std::env::vars_os()` (last duplicate wins). A missing key yields `""`, never nil/None, for `$X`, `Env.X`, and `Env['X']`.
3. Implement identifier lexing exactly: start is `_`, `$`, or a Unicode letter; continue with those or a Unicode digit. Patch every identifier starting with `$` except `$env` into `Env[<rest>]`, keeping the identifier's position for errors.
4. Implement static typing with the three natures that matter (bool, string, int/float, plus `unknown` for ternary/`$env`/nil). Emit `invalid operation: OP (mismatched types L and R) (line:col)` at the **operator** position, even for short-circuited branches. Do not coerce strings to numbers. Only `int()`/`float()` convert (Atoi/ParseFloat semantics: no whitespace, `+` allowed).
5. AsBool: a known non-bool type gives `expected bool, but got <nature>` (no position; natures `string`, `int`, `float`, `unknown`, ...). An unknown type is cast at runtime: nil becomes false, and any other non-bool gives `invalid operation: bool(<GoType>) (1:1)` + snippet. Decide (and record in RULES.md) how to spell `*cmdutil.WhenEnv` for `--when '$env'`.
6. Error rendering must equal `file.Error.format`: `msg (L:C)\n | <line, tabs replaced by a space>\n | <C-1 dots>^`, with the column counted in runes. Print to **stdout** and exit 1.
7. Unescape strings with Go/expr rules (`\a \b \f \n \r \t \v \\ \' \" \` \? \xHH \uHHHH \u{..} \UHHHHHHHH \NNN`). Raw backtick strings take no escapes. Do not use `expr-lang`'s replace chain.
8. `matches`: use `regex` but force ASCII classes to mimic RE2. For example, build with `RegexBuilder::new(p).unicode(false)` where valid, or pre-translate `\d \w \s \b` to ASCII classes. Validate constant patterns at check time and map the error text to `error parsing regexp: …` (Go wording). This needs a lookup table for the common RE2 error kinds; accept that rare kinds will differ and note it in RULES.md.
9. String ops are bytewise (`==`, `<`, `contains`, `startsWith`, `endsWith`). `len` is a rune count. `+` concatenates strings. `/` is float division. `%` by a constant 0 is a compile error.
10. Seed replay cases from `cmdutil/when_test.go` plus the probe matrix in 2.8 (and the trap inputs in 3.1). Every listed Go output was captured from v1.17.8 and can be pasted directly as an expected value.
