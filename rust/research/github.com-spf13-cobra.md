# github.com/spf13/cobra (+ github.com/spf13/pflag) -> Rust

Research for the tbls Go->Rust port. Primary sources: cobra and pflag source in the Go module cache
(`/root/go/pkg/mod/github.com/spf13/cobra@v1.10.2`, abbreviated `cobra/`;
`/root/go/pkg/mod/github.com/spf13/pflag@v1.0.9`, abbreviated `pflag/`), Go's
`encoding/csv` and `strconv` from the go1.27.3 toolchain (`$GOROOT/src/...`), the tbls tree, and the
clap 4.6.10 / clap_builder 4.6.10 / clap_lex 1.1.2 sources in `~/.cargo/registry/src/*/`.

"Observed" outputs below come from three probes run on 2026-12-10:
- the real tbls binary built from this tree (`go build`, go1.27.3), run with `PATH=/usr/bin:/bin`
  in an empty directory (plus a fake `tbls-foo` plugin for external-subcommand cases);
- a Go probe built against cobra v1.10.2 + pflag v1.0.9 with a `doc`-shaped flag set
  (StringSlice `--table`, bool `-f/--force`, bool `-j`, string `-t`, string `--dsn`, int `--distance`);
- a Rust probe built against `clap = "=4.6.10"` with the same flag set, once "naive"
  (`ArgAction::SetTrue`, `value_delimiter(',')`) and once "tuned" (`num_args(0..=1)`,
  `require_equals(true)`, `default_missing_value("true")`, `allow_hyphen_values(true)`).

## 1. Version and call sites

Pinned: `github.com/spf13/cobra v1.10.2` (go.mod:41). pflag is indirect: `github.com/spf13/pflag
v1.0.9` (go.mod:168, go.sum:407-408); cobra v1.10.2 itself requires pflag v1.0.9 (cobra/go.mod).
A `pflag@v1.0.10` directory also exists in the module cache but is NOT selected by MVS for tbls.
tbls never imports pflag directly; every flag goes through `cmd.Flags()`.

Toolchain: go1.27.3. Errors from cobra/pflag reach the user through tbls' own `printError`
(cmd/root.go:294-302), not through cobra (root sets `SilenceErrors`/`SilenceUsage`).

| Call | File:line | Notes |
|---|---|---|
| import | cmd/root.go:39, completion.go:30, diff.go:33, out.go:42, doc.go:37, ls.go:33, lint.go:33, coverage.go:35, version.go:27 | |
| `rootCmd` (`SilenceErrors`, `SilenceUsage`, `Args: cobra.ArbitraryArgs`, `DisableFlagParsing: true`, `ValidArgsFunction`) | cmd/root.go:108-198 | root parses its own args with `cmdutil.PickOption` (cmdutil/option.go:8-38) |
| `cmd.Println(cmd.UsageString())` | cmd/root.go:129 | no-arg case; goes to **stderr** |
| `cmd.HelpFunc()(cmd, args)` | cmd/root.go:138, :145 | help to **stdout** |
| `cmd.PrintErrf(...)` | cmd/root.go:144, :148-149, :174 | stderr |
| `rootCmd.Execute()` | cmd/root.go:208 | error -> `printError` (stdout) -> exit 1 |
| `rootCmd.SetUsageTemplate(rootUsageTemplate)` | cmd/root.go:217 (template :76-99) | inherited by every subcommand |
| root flags `--when`, `-c/--config`, `--dsn` | cmd/root.go:218-220 | shown in help only; parsing is PickOption |
| `genValidArgsFunc`, `cobra.ShellCompDirective*` | cmd/root.go:224-254 | dynamic completion of `tbls-*` plugins |
| `completionCmd` (`ValidArgs`, custom `Args` + `cobra.OnlyValidArgs`, `GenBash/Zsh/Fish/PowerShellCompletion`) | cmd/completion.go:36-104; flag `-o/--out` :107 | `GenFishCompletion(o, true)` = with descriptions |
| `diffCmd` (`Args: cobra.MaximumNArgs(2)`) | cmd/diff.go:37-41; flags :171-175; `MarkZshCompPositionalArgumentFile(2)` :176 | |
| `docCmd` | cmd/doc.go:46-50; flags :166-179; `MarkZsh...` :181 | 4 StringSlice flags |
| `lintCmd` | cmd/lint.go:37-41; flags :116-118; `MarkZsh...` :119 | |
| `lsCmd` | cmd/ls.go:39-43; flags :131-138 | IntVarP `--distance`, bool `-l` |
| `outCmd` | cmd/out.go:53-57; flags :186-197 | `-t/--format` default `"json"` |
| `coverageCmd` | cmd/coverage.go:41-45; flags :121-124 | `-t/--format` (no default) |
| `versionCmd` (`Run`, no flags, no `Args`) | cmd/version.go:31-41 | extra args ignored |
| tests driving `rootCmd.RunE`, `SetOut`, `SetErr` | cmd/root_test.go:14-123 | |

Short-flag letters are per-command and collide in meaning: `-t` is `--er-format` in doc/diff but
`--format` in out/coverage; `-c` is `--config` everywhere it exists; `-o` is `--out` in out/completion.
`diff` has no `--dsn`, `--table`, `--include`... (cmd/diff.go:171-175); `ls` has no `--sort`/`--when`.

## 2. Semantics tbls depends on

### 2.1 Command routing (cobra `Find`)

1. cobra finds the subcommand **before** any flag parsing, by `stripFlags` on the ROOT flag set
   (cobra/command.go:674-711, called from `Find` :757-781). Rules: `--` stops the scan;
   `--name` without `=` whose flag is unknown or is not a NoOptDefVal (bool) flag is assumed to take
   the next arg as its value; same for a 2-char `-x`; anything not starting with `-` is a command word.
   Root's flag set holds only the three string flags (`-c`, `--dsn`, `--when`); the help flag is
   added later, in `execute` (command.go:916), so at Find time `-h` / `--help` and every *unknown*
   flag are also assumed to take a value.
   Observed consequences on real tbls:
   - `tbls -c x.yml doc` and `tbls -cx.yml doc` run `doc` with `-c x.yml` (exit 1, `failed to load config file: open .../x.yml: ...` on stdout).
   - `tbls --dsn foo://x doc` runs `doc` (`unsupported driver 'foo'`).
   - `tbls -t svg doc` runs `doc` with `-t svg` (root does not know `-t`, so it skipped `svg`).
   - `tbls -f doc`, `tbls --sort doc`, `tbls -l ls`, `tbls -- doc`: the unknown flag swallows the
     command word, nothing is found, root RunE gets `["-f","doc"]` etc. -> stderr
     `Error: unknown flag: '-f'` + root help on stdout, exit 1.
   - `tbls -h doc`, `tbls --help doc`: root help on stdout, exit 0 (root RunE, root.go:137-139).
   - `tbls x doc`: `Error: unknown command "x" for "tbls"` (first non-flag word only).
2. The found subcommand receives the whole argv minus the first occurrence of its name
   (`argsMinusFirstX`, command.go:716-746), so flags before the command word are parsed by the
   subcommand's flag set.
3. Name match is exact and case-sensitive (`EnablePrefixMatching`/`EnableCaseInsensitive` default
   false, cobra/cobra.go:55-62): `tbls do`, `tbls DOC` -> root RunE -> unknown command.
4. Because root has `Args` set, `legacyArgs` (cobra/args.go:28-39) is never used, so cobra never
   prints its own `unknown command ... Did you mean this?` text; tbls prints its own (root.go:148-149):
   `Error: unknown command "dc" for "tbls"\nRun 'tbls --help' for usage.\n` on stderr, exit 1,
   with **no suggestions**.
5. Hidden commands always present: `__complete` and alias `__completeNoDesc` (cobra/completions.go:29-34,
   231-236). A default `completion` command is NOT added because tbls defines one
   (completions.go:750-755). `help` is added by `InitDefaultHelpCmd` (command.go:1263-1300).

### 2.2 Root command (DisableFlagParsing + PickOption)

- `DisableFlagParsing` makes `ParseFlags` a no-op (command.go:1869-1871) and passes raw args to
  RunE (command.go:964-966), including `--` (`tbls -- doc` -> args `["--","doc"]`).
- `PickOption` (cmdutil/option.go:8-38) removes `-c V`, `-c=V`, `--config ...`, `--when ...`,
  `--dsn ...` from **anywhere** in argv, including after the plugin name: `tbls foo -c x --dsn y`
  passes no args to `tbls-foo`. A trailing option without value stays in place
  (`tbls -c` -> `Error: unknown flag: '-c'` + help, exit 1). Last occurrence wins.
  Short-attached `-cx.yml` is NOT recognised by PickOption (only by cobra routing to a subcommand):
  `tbls -cx.yml foo` -> `tbls---cx.yml` lookup fails -> `Error: unknown flag: '-cx.yml'`.
- Order in RunE (root.go:118-151): pick options -> evaluate `--when` (false => exit 0, silent, even
  for `--help`) -> no args => usage to **stderr** followed by an extra blank line (`Println` of a
  string that already ends in `\n`; `Println`/`Print` go to `OutOrStderr`, command.go:1435-1442,
  398-400), exit 0 -> `-h`/`--help` as args[0] => help to stdout, exit 0 -> `LookPath("tbls-"+args[0])`
  -> on miss: arg starting with `-` => stderr `Error: unknown flag: '<arg>'\n` then help to stdout,
  exit 1; else unknown-command text, exit 1.
- External subcommand: child stdout/stderr/stdin inherited; env gets `TBLS_DSN`, `TBLS_CONFIG_PATH`,
  optional `TBLS_SCHEMA` (temp file). A non-zero child exit is **not propagated**:
  observed `tbls foo` with a plugin exiting 3 -> tbls prints `exit status 3` on **stdout**
  (`printError(err)` of `*exec.ExitError`) and exits **1**.

### 2.3 Subcommand flag parsing (pflag v1.0.9 `parseArgs`)

All subcommands use pflag with `ContinueOnError`, interspersed on (default), `SortFlags` true.
- Interspersed positionals: `doc pos1 -f pos2` -> args `[pos1 pos2]`, force=true (pflag/flag.go:1129-1141).
- `--` ends flags; everything after is positional (flag.go:1143-1147): `doc -- -f pos` -> args `[-f pos]`.
  But `--` as a flag VALUE is just a value: `doc --table --` -> tables `["--"]`.
- A lone `-` and `""` are positionals (flag.go:1133).
- Long: `--name=value`, `--name value`; bool (NoOptDefVal "true") never consumes the next arg
  (flag.go:978-1036). `---x` and `--=x` -> `bad flag syntax: ---x` (flag.go:981-983, errors.go:142).
  No prefix abbreviation: `--fo` -> `unknown flag: --fo`. Case-sensitive: `--Table` unknown.
- Short (flag.go:1038-1126): clusters `-fj`; value forms `-t=svg`, `-tsvg`, `-t svg`; inside a
  cluster the first value-taking flag eats the rest: `-fjtsvg` -> force, adjust, er=`svg`;
  `-tfj` -> er=`fj`. `-f=false` sets false. `-f false` sets true and `false` is positional.
- A value-taking flag takes the next arg **even if it starts with `-`**: `--dsn -f` -> dsn=`-f`;
  `-t -f` -> er=`-f`; `--er-format --dsn` -> er=`--dsn`.
- Repeated scalar flags: last wins, no error (`--dsn=a --dsn=b` -> `b`).
- Bool values: `strconv.ParseBool` (pflag/bool.go:20-24): `1 t T TRUE true True 0 f F FALSE false False`;
  anything else -> `invalid argument "yes" for "-f, --force" flag: strconv.ParseBool: parsing "yes": invalid syntax`.
- Int (`--distance`): `strconv.ParseInt(s, 0, 64)` (pflag/int.go:13-17): base prefixes and
  underscores accepted: `0x10`=16, `010`=8, `0b11`=3, `1_0`=10, `+5`=5, `-1` ok; `--distance=`
  -> `invalid argument "" for "--distance" flag: strconv.ParseInt: parsing "": invalid syntax`;
  overflow -> `...: value out of range`.
- StringSlice (`--table`, `--include`, `--exclude`, `--label`): each occurrence is parsed as ONE CSV
  record by Go `encoding/csv` (pflag/string_slice.go:22-29) and appended (first occurrence replaces
  the default, :42-54). Observed:
  - `--table a,b --table c` -> `[a b c]`
  - `--table 'a,"b,c"'` -> `[a "b,c"]` (quoted comma kept)
  - `--table '"a""b",c'` -> `[a"b c]`
  - `--table ''` / `--table=` -> `[]` (empty string = no elements, string_slice.go:23-25);
    `--table a,b --table=` -> `[a b]`
  - `--table a,,b` -> `[a "" b]`; `--table ,` -> `["" ""]`; `--table a,` -> `[a ""]`
  - `--table ' a , b '` -> `[" a " " b "]` (no trimming)
  - `--table $'a\nb'` -> `[a]` (only the first record is read; rest silently dropped)
  - `--table $'\na,b'` -> `[a b]` (leading blank line skipped)
  - `--table $'\n'` -> `invalid argument "\n" for "--table" flag: EOF`
  - `--table $'"a\r\nb",c'` -> `["a\nb" c]`; `--table $'a\r'` -> `[a]`
  - `--table 'a"b'` -> `invalid argument "a\"b" for "--table" flag: parse error on line 1, column 2: bare " in non-quoted-field`
  - `--table '"a'` -> `...: parse error on line 1, column 3: extraneous or missing " in quoted-field`
  - `--table ' "a"'` -> `...: column 2: bare " in non-quoted-field`
- tbls concatenates `--table` then `--include` regardless of command-line order
  (doc.go:148, out.go:174, ls.go:122).
- Non-UTF-8 argv bytes are accepted and passed through (`--dsn $'\xff'` -> dsn `"\xff"`).

### 2.4 Error texts (pflag/errors.go) and where they go

All parse errors are returned from `Execute`, printed by tbls `printError` with `fmt.Println(err)` to
**stdout**, no `Error:` prefix, no usage, exit 1 (cmd/root.go:208-213, 294-302; cobra suppresses its
own print because root `SilenceErrors`/`SilenceUsage`, command.go:1157-1168).

| Input | stdout (exit 1) | Source |
|---|---|---|
| `doc --bogus` | `unknown flag: --bogus` | errors.go:40 |
| `doc -x` | `unknown shorthand flag: 'x' in -x` | errors.go:44 |
| `doc -fx` | `unknown shorthand flag: 'x' in -x` (the *remaining* cluster, not `-fx`) | flag.go:1038-1069 |
| `doc -=x` | `unknown shorthand flag: '=' in -=x` | |
| `doc --dsn` | `flag needs an argument: --dsn` | errors.go:78 |
| `doc -t`, `doc -jt` | `flag needs an argument: 't' in -t` | errors.go:75 |
| `doc --force=maybe` | `invalid argument "maybe" for "-f, --force" flag: strconv.ParseBool: parsing "maybe": invalid syntax` | errors.go:105-116 (flag name is `-s, --long` when a shorthand exists, else `--long`) |
| `ls --distance abc` | `invalid argument "abc" for "--distance" flag: strconv.ParseInt: parsing "abc": invalid syntax` | |
| `diff a b c` | `accepts at most 2 arg(s), received 3` | cobra/args.go:84-91 |
| `completion` | `accepts 1 arg, received 0` | cmd/completion.go:53-55 |
| `completion foo` | `invalid argument "foo" for "tbls completion"` | cobra/args.go:51-66 (suggestion suffix is empty: completion has no subcommands) |
| `doc a b c`, `out a b` | `too many arguments` | tbls own (doc.go:135, out.go:164, lint.go:99, coverage.go:108) |
| `completion --when x` | `unknown flag: --when` | |
| DEBUG=true + any error | error + Go stack traces | root.go:295-298 (not reproducible; never record with DEBUG set) |

Evaluation order inside a subcommand (cobra/command.go:905-1060): flag parse error -> `-h/--help`
(help, exit 0) -> `Args` validator (`diff`, `completion` only) -> RunE (tbls checks `--when` first,
then its own "too many arguments"). Hence:
- `tbls doc -h --bogus` and `tbls doc --bogus -h` -> `unknown flag: --bogus`, exit 1 (parse fails before help).
- `tbls doc -hf` -> help, exit 0; `tbls doc --help=false` -> runs doc.
- `tbls diff a b c --when false` -> `accepts at most 2 arg(s), received 3`, exit 1, but
  `tbls doc a b c --when false` -> exit 0, silent.
- `tbls version extra` -> prints version, exit 0 (no `Args`, no legacyArgs because it has no subcommands).

### 2.5 Help and usage text

- Help = `trimRightSpace(Long or Short) + "\n\n" + UsageString` to **stdout**
  (defaultHelpTemplate, command.go:2042-2044; HelpFunc command.go:484-504). Root Long is one line;
  `completion` Long ends with `\n` which is trimmed.
- Usage template is tbls' `rootUsageTemplate` (root.go:76-99) for every command (inherited,
  command.go:461-472, 592-601). Root prints `Usage:\n  tbls [command]` (UseLine `tbls [flags]`
  suppressed by the template). Subcommands print `  tbls doc [DSN] [DOC_PATH] [flags]` (UseLine appends
  ` [flags]`, command.go:1482-1498). Subcommands get no "Global Flags" section (root flags are not
  persistent) and no trailing `Use "..."` line (no subcommands). Output ends in exactly one `\n`.
- Commands listed sorted, padded with `rpad(name, NamePadding)` where padding = max(11, longest
  name) (command.go:583-589, cobra.go:174-177): `  completion  output shell completion code`.
  The `help` command is listed (`Help about any command`); `__complete` is hidden.
- Flag lines (pflag `FlagUsagesWrapped(0)`, flag.go:705-760): sorted by long name; `-h, --help` is
  inserted with usage `help for <cmd>` (command.go:1219-1233); `  -c, --config string` or
  `      --dsn string`; type words: `string`, `strings` (StringSlice), `int`, none for bool
  (flag.go:592-631); the usage column starts at (longest left part in this flag set) + 3 spaces (Fprintln separators + padding)
  (flag.go:766-770); no wrapping, so `--viewpoint`'s long usage stays on one line; non-zero defaults get
  ` (default "json")` (string, quoted with %q) — only `out -t` has one. Trailing whitespace of the
  whole block trimmed by the template.
- `tbls help <cmd>` == `tbls <cmd> --help`; `tbls help`, `tbls help nosuch`, `tbls help x doc` print
  ROOT help (Find never errors because root accepts args), exit 0, so cobra's
  `Unknown help topic` (command.go:1296) is unreachable. `tbls help help` prints the help command's help.
- Bare `tbls`: root *usage* (no Long line) to **stderr** + extra `\n`, exit 0.
- `tbls --bogus`: stderr `Error: unknown flag: '--bogus'\n` then root help on stdout, exit 1.

### 2.6 Completion

- `tbls completion bash` uses cobra's legacy `GenBashCompletion` (v1 script, starts
  `# bash completion for tbls                                 -*- shell-script -*-`), zsh/fish/powershell
  use the `__complete` protocol. Scripts depend only on the command tree, so they are constant for a
  given tbls version (the `-o` path is `filepath.Clean`ed and created with `os.Create`).
- `tbls __complete <args...> <toComplete>`: stdout lines `value\tdescription`, then `:<directive int>`;
  stderr `Completion ended with directive: ShellCompDirectiveNoFileComp` (completions.go:293).
  Observed `tbls __complete ""` lists subcommands, `help`, then plugins (`foo\ttbls-foo`), then `:4`.
  `tbls __complete doc --t` -> `--table\ttarget table (tables to include)`, `:4`.

## 3. Rust crates

### clap 4.6.10 (clap_builder 4.6.10) — fit: partial (router only; not for byte-exact parsing/errors)

Already used by the front door (`rust/app/Cargo.toml`: `clap = "4"`, `rust/app/src/cli.rs`) as a
router that falls back to the original on any rejection. That is safe as long as clap only ever
*rejects* or routes identically; it cannot be the parser that produces tbls' output. Traps,
all observed with the clap probe vs the pflag probe:

| Input (doc) | pflag / tbls | clap naive | clap tuned |
|---|---|---|---|
| `--table 'a,"b,c"'` | `[a "b,c"]` | `[a "\"b" "c\""]` (`value_delimiter` is a plain `split`, clap_builder/src/parser/parser.rs:1177-1195) | same |
| `--table=` / `--table ''` | `[]` | `[""]` | `[""]` |
| `--table a,b --table=` | `[a b]` | `[a b ""]` | same |
| `--table $'a\nb'` | `[a]` | `["a\nb"]` | same |
| `--table 'a"b'` | error, exit 1 | `[a"b]` | same |
| `--dsn -f` | dsn=`-f` | `error: a value is required for '--dsn <dsn>'...` exit 2 | dsn=`-f` (needs `allow_hyphen_values(true)` on every value arg) |
| `--force=false` | false | `error: unexpected value 'false' for '--force' found` exit 2 (SetTrue) | `"false"` (needs `num_args(0..=1)`+`require_equals(true)`+`default_missing_value("true")` and a Go-ParseBool value parser) |
| `-f=false` | false | `error: unexpected argument '-=' found` | ok |
| `--force=T` / `TRUE` | true | error | raw string, must be mapped by own ParseBool |
| `--dsn=a --dsn=b` | `b` | `error: the argument '--dsn <dsn>' cannot be used multiple times` (clap_builder/src/error/format.rs:158) exit 2 | same unless `args_override_self(true)` |
| `-f -f` | ok | ok | error (multiple times) |
| `-h --bogus` | `unknown flag: --bogus` exit 1 | help, exit 0 (help short-circuits) | same |
| `--help=false` | runs command | `unexpected value 'false' for '--help'` | same |
| `--bogus` | stdout `unknown flag: --bogus`, exit 1 | stderr `error: unexpected argument '--bogus' found\n\n  tip: ...\n\nUsage: ...\n\nFor more information, try '--help'.\n`, exit 2 (`USAGE_CODE`, clap_builder/src/util/mod.rs:32, error/mod.rs:233-239) | same |
| `-fx` | `unknown shorthand flag: 'x' in -x` | `unexpected argument '-x' found` | same |
| `--fo` | `unknown flag: --fo` | adds `tip: a similar argument exists: '--force'` | same |
| `--dsn $'\xff'` (String parser) | accepted | `error: invalid UTF-8 was detected` exit 2 | same (use `OsString`) |
| `--distance 0x10`, `1_0` | 16, 10 | `value_parser!(i64)` rejects | needs own ParseInt(base 0) |
| `-tfj`, `-fjtsvg`, `-tsvg`, `-t=svg`, `pos1 -f pos2`, `-- -f`, `-` | as 2.3 | same as pflag | same |

Further clap differences: clap help/usage layout (`Usage: x [OPTIONS]`, `Options:` section, two
spaces before help text, wrapping) shares nothing with cobra's template; clap's `ErrorKind` does
not carry the pflag specifics (remaining shorthand cluster `-x` in `-fx`, `-s, --long` flag naming,
Go `strconv`/`csv` cause strings), so errors cannot be re-rendered byte-for-byte from a clap
`Error`. clap has no notion of cobra's root-level `stripFlags` routing (2.1) nor of an unknown first
word becoming an external plugin. Router-specific trap in the current front door
(`rust/app/src/cli.rs:24`): root `--when` is declared `ArgAction::Count`, so `tbls --when EXPR doc`
would be routed by clap to ROOT with positionals `[EXPR, doc]`, while cobra routes it to `doc` with
`--when EXPR` (2.1); the root unit must fall back for this shape (needs a replay case; not run).

### clap_lex 1.1.2 — fit: partial

Only a tokenizer over `OsStr` (long/short/`--`/`-` classification). It does not implement value
attachment rules, NoOptDefVal, CSV, or error messages; it saves little over a hand loop and its
"stdio" / "escape" notions must be mapped onto pflag's (`-` positional; `---x` / `--=x` bad syntax).

### No crate (hand-written pflag-compatible parser) — fit: good (recommended for byte-exactness)

~300 lines: port `parseArgs`/`parseLongArg`/`parseSingleShortArg` (pflag/flag.go:978-1158) over
`Vec<OsString>`, the four error types (pflag/errors.go), Go `strconv.ParseBool`, `strconv.ParseInt(s,0,64)`
with error texts, and a one-record Go `encoding/csv` reader (`$GOROOT/src/encoding/csv/reader.go`,
`readRecord` :297: no trim, `""` escape, `\r\n`->`\n` in quotes, skip leading empty lines, `EOF`
error on empty input after skipping, `bare "` / `extraneous or missing "` with line/column). The
help renderer is a direct port of `rootUsageTemplate` + `FlagUsagesWrapped(0)`, data-driven from a
static table of the 9 commands. No csv crate is in the local registry; the `csv` crate's parser is
not Go-compatible anyway (it is lazy about quotes by default).

## 4. Port guidance

1. Keep clap (if at all) only as the front-door router that falls back on rejection; do the real
   parsing in a pflag-compatible module so every accepted spelling and every error string matches.
2. Errors from flag/arg parsing and RunE: `println!` to **stdout**, exit **1**. Never exit 2. Only
   the root's own messages (`Error: unknown flag: '...'`, `Error: unknown command "..." for "tbls"`,
   `Run 'tbls --help' for usage.`, the TBLS_SCHEMA warning) go to stderr; write stderr before the
   following stdout help and flush both.
3. Help to stdout, exit 0; bare `tbls` usage to stderr with an extra trailing `\n`, exit 0.
4. Reproduce cobra routing: subcommand = first non-flag word after skipping values of `-c`, `--dsn`,
   `--when` AND of any unknown `--x`/2-char `-x` without `=`; stop at `--`; flags placed before the
   command word go to the subcommand's parser.
5. Root path: port `PickOption` (already in `rust/cmdutil-rs`) and keep its anywhere-in-argv
   stripping; external plugin exit status is not propagated: print `exit status N` (or
   `signal: killed`) to stdout and exit 1.
6. StringSlice: Go CSV per occurrence, empty value = zero elements, append across occurrences,
   `--table` list before `--include` list.
7. Bool flags: `--f=VAL`/`-f=VAL` via Go ParseBool; bare `-f` never consumes the next arg.
   Int flags: ParseInt base 0 with underscores. Value flags always consume the next arg, even `-x`/`--`.
8. Preserve evaluation order: parse errors > `-h` > `Args` validator (diff: `accepts at most 2
   arg(s), received N`; completion) > `--when` > tbls' `too many arguments`.
9. Completion: embed the four scripts generated by the Go binary as golden strings (regenerate when
   flags change) and port the `__complete`/`__completeNoDesc` protocol (stdout `value\tdesc` lines +
   `:<directive>`, stderr `Completion ended with directive: ...`), or route `__complete*` to the
   original until ported.
10. Replay cases worth recording: `tbls`, `tbls -h`, `tbls --bogus`, `tbls -c`, `tbls nosuch`,
    `tbls -c X doc`, `tbls -t svg doc`, `tbls -f doc`, `tbls -- doc`, `tbls help`, `tbls help nosuch`,
    `tbls doc --help`, `tbls out --help`, `tbls doc -fx`, `tbls doc -jt`, `tbls doc --force=maybe`,
    `tbls ls --distance 0x1`, `tbls doc --table 'a,"b,c"'`, `tbls doc --table=`, `tbls doc -h --bogus`,
    `tbls diff a b c --when false`, `tbls doc a b c --when false`, `tbls completion foo`,
    `tbls version extra`, a plugin exiting non-zero. Never record with `DEBUG` set.
