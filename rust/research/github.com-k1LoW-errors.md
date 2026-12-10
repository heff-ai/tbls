# github.com/k1LoW/errors: research for the tbls Go to Rust port

## 1. Pinned version and tbls call sites

- Pinned: `github.com/k1LoW/errors v1.2.1` (`go.mod:25`, `go.sum:311-312`). Source read from
  `$(go env GOMODCACHE)/github.com/k1!lo!w/errors@v1.2.1/` (`errors.go` 178 lines, `astype.go`, `astype_go126.go`).
- The package has no dependencies (its own `go.mod` has no `require` lines). It is a drop-in replacement for the stdlib `errors` package with three additions (`WithStack`, `StackTraces`, `Errors`).
- **The package has no `Errorf`.** Every `Errorf` in tbls is `fmt.Errorf` from the stdlib: 30 calls use `%w` and 59 do not, outside tests.
- tbls uses only `WithStack`, `New`, `Is` and `StackTraces`. It does not use `As`, `AsType`, `Join`, `Unwrap` or `Errors`.
- `datasource/mongo.go` and `datasource/databricks.go` import the stdlib `"errors"` for `errors.New`. The behavior is the same.

Call sites (file: line numbers). 30 files, 289 calls, almost all `errors.WithStack`:

| file | lines | functions used |
|---|---|---|
| cmd/completion.go | 72,86,90,94,98 | WithStack |
| cmd/coverage.go | 92,108 | WithStack, New |
| cmd/doc.go | 85,89,135 | WithStack, New |
| cmd/lint.go | 99 | WithStack, New |
| cmd/out.go | 127,164 | WithStack, New |
| cmd/root.go | 105 (`errReported = errors.New("reported")`), 209 (`errors.Is(err, errReported)`), 298 (`errors.StackTraces`) | New, Is, StackTraces |
| cmdutil/when.go | 46,50 | WithStack |
| config/config.go | 394,433,607,638,666,740 | WithStack, New (638) |
| datasource/azuresql.go | 69 | WithStack |
| datasource/datasource.go | 49,135,141,189,218,252,278 | WithStack |
| drivers/bq/bq.go | 35 | WithStack |
| drivers/clickhouse/clickhouse.go | 34,63,83,140,146,173,191,214,244,251,258,265,282,294,303,327,340 | WithStack |
| drivers/databricks/databricks.go | 58 | WithStack |
| drivers/dynamo/dynamo.go | 54 | WithStack |
| drivers/mongodb/mongodb.go | 42 | WithStack |
| drivers/mssql/mssql.go | 43,138,146,151,202,209,214,242,262,278,313,328,357,379,396,421,431,442,453,469,481,490,514,530,557,568,599,613,625 | WithStack |
| drivers/mysql/mysql.go | 73,134,150,183,200,223,241,246,275,293,305,315,337,344,411,430,494,506,604,618,681 | WithStack |
| drivers/postgres/postgres.go | 37,41,49,55,67,73,83,89,120,137,154,161,170,188,224,237,252,256,272,295,309,429,439,450,459,464,474,488,519,531,583,718,758 | WithStack |
| drivers/snowflake/snowflake.go | 27,33,46,64,71,82,102 | WithStack |
| drivers/spanner/spanner.go | 36,58,62,70,104,108,117,149,153,162,203,207,221,304,308,319 | WithStack; `errors.Is(err, iterator.Done)` at 58,104,149,203,304 |
| drivers/sqlite/sqlite.go | 47,51,61,76,122,140,165,190,222,253,275,286,295,307,314,364,376,555 | WithStack |
| output/config/config.go | 93,99 | WithStack, New("not supported") |
| output/dot/dot.go | 44,54,64,69,79,89,101,129,139,145,154,160 | WithStack |
| output/gviz/gviz.go | 42,51,60,74,83,87,90,94,105,109,114,122,126,136,139,149,152,172,178,185,199 | WithStack, New (109) |
| output/md/md.go | 52,70,79,97,107,112,127,138,142,147,159,163,172,176,180,190,194,198,214,219,224,230,257,265,294,321,329,340,366,399,426,440,468,474,483,489,498,504 | WithStack, New (142) |
| output/mermaid/mermaid.go | 36,42,51,57,66,75,85,89,100 | WithStack |
| output/plantuml/plantuml.go | 36,42,51,57,66,75,85,89,100 | WithStack |
| output/xlsx/xlsx.go | 108,157 | WithStack |
| schema/filter.go | 21,50,196 | WithStack |
| schema/schema.go | 251,264,281,399,424,442,460,531,544,557,570 | WithStack |

User-visible sentinel messages created with `errors.New`: `"too many arguments"` (cmd/doc.go:135, cmd/lint.go:99, cmd/out.go:164, cmd/coverage.go:108), `"er.showColumnTypes: must be true at least one"` (config/config.go:638), `"not supported"` (output/config/config.go:99), `"output files already exists"` (output/md/md.go:142), `"output ER diagram files already exists"` (output/gviz/gviz.go:109), and `"reported"` (cmd/root.go:105, never printed).

## 2. Semantics tbls depends on (with sources)

All `errors.go` line numbers refer to `errors@v1.2.1/errors.go`.

1. **`WithStack` never changes the message.** `errorWithStack.Error()` returns `errws.Err.Error()` unchanged (errors.go:134-137). `fmt.Println(WithStack(e))` prints exactly what `fmt.Println(e)` prints. Checked with a probe: `%v` and `%+v` both print the plain message. The type has no `Format` method, so `%+v` adds nothing.
2. **`WithStack(nil)` returns `nil`** (errors.go:57-60). The common pattern `return errors.WithStack(err)` passes nil through unchanged.
3. **The first stack wins.** If `errors.As` finds an `*errorWithStack` anywhere in the chain (through `%w` wrappers and `Join` members), `WithStack` returns the error unchanged (errors.go:62-65; README "first stack trace wins"). Each linear chain therefore holds at most one stack: the one captured at the deepest `WithStack` call. A `fmt.Errorf` without `%w` breaks the chain, so a later `WithStack` captures a new stack.
4. **`WithStack` keeps the chain intact.** `Unwrap()` returns the inner error (errors.go:139-141), so `Is` and `As` see through it. Probe: `errors.Is(WithStack(fmt.Errorf("x: %w", WithStack(os.ErrNotExist))), os.ErrNotExist) == true`.
5. **`Is`, `As`, `New`, `Join` and `Unwrap` are thin wrappers around the stdlib** (errors.go:20-53). `Is` matches by `==` or by an `Is` method, walking `Unwrap() error` and `Unwrap() []error`. See https://pkg.go.dev/errors#Is.
6. **`StackTraces(err)`** (errors.go:75-92):
   - If `err` is directly a join error (a type assertion, not `errors.As`), it recurses over the members.
   - Otherwise it uses `errors.As` to find the single `*errorWithStack` and returns `[that]`. If none is found it returns an empty slice.
   - `stackTraces.String()` (errors.go:120-132) writes `errws.Error()`, which is the message of the error that was stacked, not the outer message. For each frame it then writes `"\n<func name>\n\t<file>:<line>"`. Multiple traces are separated by `"\n"`.
   - Frames come from `runtime.Callers(2, ...)`, capped at `MaxStackDepth = 50` (errors.go:18, 67-68). Names use Go's format, for example `github.com/k1LoW/tbls/config.(*Config).Load`. Files are absolute paths on the build host (errors.go:162-178).
7. **How the CLI prints errors (cmd/root.go):**
   - `rootCmd` has `SilenceErrors: true, SilenceUsage: true` (root.go:112-113). In cobra v1.10.2 the root's flag silences the whole tree (`cobra@v1.10.2/command.go:1157-1165`). Cobra therefore never prints errors itself, including flag-parse errors of subcommands.
   - `Execute()` (root.go:200-213) calls `printError(err)` and then `os.Exit(1)`. It skips the print when `errors.Is(err, errReported)`, because in that case the message was already written to **stderr** with `cmd.PrintErrf` (root.go:144-150).
   - `printError` (root.go:294-301):
     ```go
     env := os.Getenv("DEBUG")
     debug, _ := strconv.ParseBool(env)
     if env != "" && debug { fmt.Println(err, errors.StackTraces(err)) } else { fmt.Println(err) }
     ```
     - The error goes to **stdout**, with no `Error:` prefix, followed by `\n`. Exit status is 1.
     - Recorded cases confirm this, each with 0 bytes on stderr:
       - `rust/app-cases/diff-missing-docpath.stdout` = `open [CWD]/sample/no_such_dir: no such file or directory\n`
       - `doc-no-dsn.stdout` = `unsupported driver ''\n`
       - `doc-exists-no-force.stdout` = `output ER diagram files already exists\n`
       - `ls-when-false.stdout` = `unknown flag: --when\n` (a cobra error that went through printError)
   - **Stack traces appear only when `DEBUG` parses as true** under Go's `strconv.ParseBool`, which accepts `1 t T true TRUE True` (`GOROOT/src/internal/strconv/atob.go:10-18`, go1.27.3). `DEBUG=yes`, `DEBUG=on` and `DEBUG=2` print no trace.
   - In debug mode `fmt.Println(a, b)` joins its operands with a single space. Probe output (go run, k1LoW/errors v1.2.1):
     ```
     DEBUG=1, err = WithStack(fmt.Errorf("load config: %w", WithStack(os.ErrNotExist))):
     load config: file does not exist file does not exist
     main.inner
     	/path/main.go:23
     main.outer
     ...
     runtime.goexit
     	/usr/local/go/src/runtime/asm_amd64.s:1700
     DEBUG=1, err = fmt.Errorf("unsupported format '%s'", "foo")   (no stack attached):
     "unsupported format 'foo' \n"      <- note the TRAILING SPACE
     ```
8. **Other print paths outside `printError`:**
   - The file-close failure in `cmd/completion.go:77` goes to stderr as `"%s\n"` with exit 1.
   - The file-close failure in `cmd/out.go:132` goes through `printError` (stdout) with exit 1.
   - The `MarkZshCompPositionalArgumentFile` failures in `doc.go:182`, `lint.go:121` and `diff.go:177` print to stderr. They run in `init()` and cannot be reached in practice.
   - `lint` with violations prints them to stdout and calls `os.Exit(1)` (lint.go:85-89). `diff` with differences prints the diff and calls `os.Exit(1)` (diff.go:147-151). Neither of these is an error value.

## 3. Recommended Rust crates

| crate | version | role | fit |
|---|---|---|---|
| `anyhow` | 1.0.105 (latest on crates.io; source read from `~/.cargo/registry/src/*/anyhow-1.0.105`) | the app-wide `Result<T, anyhow::Error>`, replacing `error` and `WithStack` | **good** for message text, nil pass-through and `Is`; **none** for byte-exact DEBUG traces |
| `thiserror` | 2.0.21 (already in the cargo registry) | typed sentinels (`ErrReported`, `TooManyArguments`, ...) where `Is` matters | good |

A custom `GoError` with a captured `std::backtrace::Backtrace` could replace anyhow. It would match no better, because Go frame names and paths cannot be reproduced.

### Traps and differences (probe: anyhow 1.0.105 and thiserror 2.0.21, rustc stable)

1. **`.context()` is not `fmt.Errorf("x: %w")`.** Go bakes the inner message into the outer string. anyhow keeps them separate.
   - Input: an open failure, wrapped as `load config`.
   - Go: `fmt.Println(fmt.Errorf("load config: %w", err))` prints `load config: <inner>`.
   - Rust: `anyhow::Error::new(io).context("load config")` prints:
     - `{}`: `load config` (inner text lost)
     - `{:#}`: `load config: No such file or directory (os error 2)`
     - `{:?}`: `load config\n\nCaused by:\n    No such file or directory (os error 2)` (`anyhow-1.0.105/src/fmt.rs:10-13, 23-30`)
2. **thiserror combined with `{:#}` doubles the message.** Given `#[error("load config: {0}")] Load(#[source] io::Error)`:
   - `{}` prints `load config: No such file or directory (os error 2)`.
   - `{:#}` prints `load config: No such file or directory (os error 2): No such file or directory (os error 2)` (verified).
   - Pick one convention for the whole app. Either bake the message (`anyhow!("load config: {e}")` or a thiserror `{0}`) and print with `{}`, or use `.context` everywhere and print with `{:#}`. Never mix the two.
3. **Do not use `.context()` to imitate `WithStack`.** `WithStack` adds no text (semantics 1). In Rust, `return errors.WithStack(err)` is just `?` or `.map_err(anyhow::Error::from)`, with no context string.
4. **Returning `Result` from `main` changes the output.** `fn main() -> anyhow::Result<()>` prints `Error: {:?}` to **stderr**, which brings the "Caused by:" block and, if `RUST_BACKTRACE` / `RUST_LIB_BACKTRACE` is set, a Rust backtrace (`anyhow-1.0.105/src/lib.rs:130-140`; std `Termination`). Go prints the bare message to **stdout**. Catch the error in `main`, `println!("{e}")`, and call `std::process::exit(1)`. Note that this sandbox has `RUST_BACKTRACE=1` set, so an unhandled `{:?}` dumped a full backtrace in the probe.
5. **std error text differs from Go's** (this is the most visible message difference).
   - Go `os.PathError.Error()` is `Op + " " + Path + ": " + Err.Error()` (`GOROOT/src/io/fs/fs.go:270`). Errno strings come from Go's own lowercase table, for example `2: "no such file or directory"` and `13: "permission denied"` (`GOROOT/src/syscall/zerrors_linux_amd64.go:1359,1370`).
   - Rust `io::Error` displays as `No such file or directory (os error 2)`: capitalised, with a suffix, and without op or path.
   - Example: Go `open [CWD]/sample/no_such_dir: no such file or directory`; Rust default `No such file or directory (os error 2)`.
   - A `go_path_err(op, path, &io::Error)` helper is needed. It should map `raw_os_error()` through Go's errno table.
6. **Matching Go's `Is`.** `anyhow::Error::is::<T>()` and `downcast_ref` see the root object and `context` layers (`anyhow-1.0.105/src/error.rs:464, 536`). They do not walk the `#[source]` chain of a thiserror enum. Use `err.chain().any(|c| c.is::<T>())` (verified) to match Go's chain walk. Go `Is` also matches by value (`==`). Model value sentinels as zero-sized types or enum variants, not as string compares.
7. **`errReported` must stay silent.** It must exit 1 with nothing on stdout, because the message already went to stderr. This needs a typed marker (`struct Reported;`) checked with `chain().any(is::<Reported>)`. Matching on the message `"reported"` would also swallow a real error whose text happens to be "reported".
8. **DEBUG output cannot be reproduced exactly.**
   - Frames are Go symbols and absolute build paths, and depth is capped at 50.
   - Only these parts can be reproduced:
     - (a) The gate: Go `ParseBool` semantics on `DEBUG`. `DEBUG=yes` gives no trace.
     - (b) The first line: `<msg> <stacked msg>`. The second message is the error text at the point where the stack was first attached. It is often the inner cause, so the line contains duplicated text such as `load config: file does not exist file does not exist`.
     - (c) The trailing-space case: when no `WithStack` is in the chain, DEBUG output is `<msg> \n`. Example: `DEBUG=1 tbls ls --when false` should print `unknown flag: --when \n`, because cobra errors carry no stack.
   - Whether a given Go error carries a stack depends on its call path. A `fmt.Errorf` without `%w` around a stacked error drops the stack (semantics 3).
9. **`Join` and `StackTraces` asymmetry** (not used by tbls today). `WithStack(Join(WithStack(a), b))` returns the join unchanged, because `errors.As` finds `a`'s stack. `StackTraces` on a `WithStack`-wrapped join takes the `errors.As` path and does not flatten the members.
10. **Exit codes.** Every error path exits 1 (root.go:205, 212). Rust's default `Termination` for `Err` also exits 1, but trap 4 covers its output, so keep the explicit `exit(1)`.

## 4. Port guidance

- Use `anyhow::Result<T>` everywhere. `errors.WithStack(err)` becomes `?` with **no** `.context()`.
- `fmt.Errorf("...: %w", err)` becomes `anyhow!("...: {err}")`. If the caller needs `Is` through it, use a thiserror variant with `#[error("...: {0}")]` plus `#[source]`. Always print with `{}`, never `{:#}` or `{:?}`.
- `fmt.Errorf` without `%w` becomes `anyhow!(...)` with the formatted inner text and no source.
- Sentinels: define a `thiserror` type per Go sentinel that is compared with `Is`. Currently that is only `errReported`. The `"too many arguments"` and similar sentinels only need their exact text.
- In `main`, write `match run() { Err(e) if e.chain().any(|c| c.is::<Reported>()) => exit(1), Err(e) => { print_error(&e); exit(1) } }`. `print_error` writes to **stdout** with `println!`.
- `print_error`:
  - Gate on `DEBUG` being one of `1 t T true TRUE True`.
  - When debug is on, print `"{e} {stacked_msg}"` plus frames, or `"{e} "` (trailing space) when no stack was attached.
  - Treat DEBUG frame lines as unportable. Leave DEBUG cases out of `app replay`, or normalise everything after the first line.
- Add a `go_errno_str(i32)` table and `go_path_err(op, path, err)` helper so that io messages match `open <path>: no such file or directory`.
- Keep cobra-style parse errors (`unknown flag: --when`) on stdout, exit 1. clap's default error output goes to stderr with a different format, so map clap errors manually.
- `errors.Is(err, iterator.Done)` in spanner is iteration control flow. In Rust it becomes `Option::None` / `while let`, not an error.
- Clear `RUST_BACKTRACE` / `RUST_LIB_BACKTRACE` in replay environments, or never format with `{:?}`, so that no backtrace text leaks into output.
