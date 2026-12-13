# gosys

Go 1.27.3's OS-dependent standard-library texts and path rules, shared by every crate of the
Rust tbls (one copy instead of six Linux-only ones), for the platforms tbls is released for
(`.goreleaser/`: linux amd64/arm64, darwin amd64/arm64, windows amd64).

| Module | Go | Per platform |
|---|---|---|
| `errno` | `syscall.Errno.Error()`, `syscall.E*` | tables of `zerrors_{linux,darwin}_{amd64,arm64}.go` (linux arm64 adds 133, darwin arm64 adds 106); windows: the invented errnos of `zerrors_windows.go`, every other number through `FormatMessageW` with Go's arguments (en-US, then language 0, else `winapi error #N`; 300-unit buffer; trailing CR/LF trimmed) |
| `signal` | `syscall.Signal.String()` | linux, darwin, windows tables |
| `oserror` | `*os.PathError`, `*os.LinkError`, `*os.SyscallError` | the caller lists the errnos whose system call matches Go's (with `errno::consts`, so the list follows the OS); a NUL byte in a path is Go's `EINVAL` |
| `osfile` | `os.Rename`, `os.ReadFile`, `fs.ErrNotExist`, `(*os.File).Close` | Unix `rename(2)` (as `std`); windows `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` like `internal/syscall/windows.Rename` (`std` first tries a POSIX-semantics rename) with Go's `fixLongPath` (`add_extended_prefix`: 248 bytes or more, a relative path counted after `Getwd()` and a separator, becomes `\\?\` + `GetFullPathNameW`, UNC `\\?\UNC\`, device paths unchanged). `read_file`: `open <path>: ...` / `read <path>: ...` with the running OS's texts (a directory: `is a directory` on Unix; on windows Go opens it with `FILE_FLAG_BACKUP_SEMANTICS` and its read fails with `Incorrect function.`, where `std`'s open gets `ERROR_ACCESS_DENIED`). `is_not_exist` (windows: file, path or network path not found), `is_enoent_or_enotdir` (lib/pq's `ErrNotExists`). `close`: close(2) once (libc, unix) / `CloseHandle` (windows) with its error, which Rust's `File` drop would discard (doc pages, `out -o`, `completion -o`) |
| `user` | `os/user.Current()`, lib/pq's windows user name | darwin: libSystem's `getpwuid_r(getuid())` with Go's buffer sizes and errors (`user: unknown userid N`); windows: `GetUserNameExW(NameSamCompatible)` (128 units, no retry) + `filepath.Base` for lib/pq, `GetUserProfileDirectoryW` of the process token for `HomeDir`; linux: the callers read `/etc/passwd` |
| `registry` | `golang.org/x/sys/windows/registry` `OpenKey(LOCAL_MACHINE, ...)` + `GetStringValue` | windows: one `RegGetValueW` (`REG_SZ`/`REG_EXPAND_SZ`, not expanded; UTF-16 up to the first NUL, invalid surrogates as U+FFFD; errors as the Win32 code with `FormatMessageW` text); elsewhere `RegError::NoRegistry`. gcpauth's GCE checks on windows (ADR-032: no PowerShell) |
| `filelock` | SQLite's win32 VFS calls (go-sqlite3 on windows), for drivers-sqlite-rs' writes | windows: `lock_file_ex(file, offset, len, exclusive, fail_immediately)` / `unlock_file_ex(file, offset, len)` (`LockFileEx`/`UnlockFileEx` with a 64-bit `OVERLAPPED` offset; `Ok(false)` for a conflicting lock), `read_mapped`/`write_mapped` (`CreateFileMappingW` + `MapViewOfFile` from the allocation-granularity boundary, as `winShmMap`: byte-range locks are mandatory for `ReadFile`/`WriteFile` but not for views); elsewhere empty |
| `process` | `(*os.ProcessState).String()` | `exit status N`, windows `exit status 0x...` from 0x10000, `signal: <name>` and ` (core dumped)` |
| `filepath` | `path/filepath`, `internal/filepathlite` | `Unix` and `Windows` rules (`Clean`, `Join`, `Split`, `Dir`, `Base`, `Ext`, `IsAbs`, `VolumeName` with drive letters, UNC, `\\?\`, `\\.\`, `\??\`, `SplitList` with quotes, `FromSlash`/`ToSlash`, `Localize`); `NATIVE` is the running OS's; `getwd` (`os.Getwd` as Go's bytes: Unix `$PWD` when it names the current directory, else `getcwd`; `stat .: ...`/`getwd: ...` errors as Go's texts) and `abs` (`filepath.Abs` on bytes: Unix `Join(Getwd(), p)`, windows `syscall.FullPath` = `GetFullPathNameW` from 100 units, its Errno text on failure) |

Selection is by `cfg(target_os)`/`cfg(target_arch)`. `unsafe` is confined to
`src/winapi.rs`, `src/registry.rs` and `src/filelock.rs` (windows) and `src/darwin.rs` (libSystem through the `libc` crate); `*_for` functions take the platform as an
argument so every table is tested on any host. Since wave 11 every text is total: an errno
past a table is Go's `errno N`, a windows code `FormatMessageW` cannot render is Go's `winapi
error #N`, a std error without an OS code is Go's text for the same refusal (`invalid argument`
for a NUL, `short write`, `unexpected EOF`), and `oserror::path_error` gives the
`op path: <errno>` text for every errno (the `allowed` list is advisory); `osfile::FileError::
Unsupported` is no longer produced. On darwin a passwd field is UTF-8 (Directory Services and
APFS store UTF-8), read lossily instead of stopping.

## Proof

- `probes/gen.sh <GOROOT> <scratch>` generates `src/tables.rs` and `tests/golden/*.txt` from
  build-tag-free copies of Go's tables (`probes/gen_tables.go.txt`); the linux/amd64 copy is
  checked against the real `syscall` package of the linux/amd64 Go that runs the generator.
  `tests/tables.rs`: every number from -3 to past the end of each table (errno and signal,
  4 unix platforms, windows' invented range, all `E*` constants), 0 mismatches.
- `probes/filepath_probe.sh <GOROOT> <scratch> <n> <seed>` prints what Go answers for Unix
  (the real `path/filepath`) and Windows (`probes/mkwinpath.py` copies the declarations of
  `internal/filepathlite/path{,_windows}.go` and `path/filepath/path_windows.go` verbatim into
  a build-tag-free package) for every string literal of Go's `path_test.go` (1,226, alone and
  in pairs) and random paths from a token alphabet (drive letters, UNC, `\\?\`, `..`, `:`,
  quotes, `;`, NUL, non-ASCII). `tests/filepath.rs` keeps 8,120 records
  (`tests/golden/filepath.jsonl`); a run over 200,000 random cases (seed 20261210, 1,822,068
  records, 3,644,136 answers for both rule sets) had 0 mismatches
  (`GOSYS_FILEPATH_CORPUS=<file> cargo test --release --test filepath`).
- `cargo clippy --all-targets --target {x86_64-unknown-linux-gnu,x86_64-apple-darwin,
  aarch64-apple-darwin,x86_64-pc-windows-gnu} -- -D warnings` is clean.

## Live runs (D11, amended: no CI)

CI is out of scope (the user's amendment to D11): the runs here stand in for it, namely the
native Linux tests and `cargo check`/`clippy` for the darwin and windows targets. The native
tests of `osfile` (`read_file` texts for a missing file, a directory and a NUL byte;
long-path prefixes) and `user` (`getpwuid_r` on darwin, `GetUserNameExW` on windows) have
not run on macOS or windows. They are on the list below. (Wine: the `wine` 9.0 installed here
aborted at start-up with `free(): invalid pointer` only because `/run/user/0` was missing; with
it created, Go's and the Rust windows binaries run under `/usr/lib/wine/wine64`, see
`rust/scripts/wine_compare.py` and the HANDOFF section "Standalone binary". Wine's results
are evidence, not a substitute for a real Windows run: Wine has its own FormatMessage texts
and file-system semantics.)

## Needs a real machine (not verifiable here)

- windows: the `FormatMessageW` texts themselves (an English system gives Go's en-US texts;
  a system without the en-US message table falls back to language 0, as Go does), and that
  the error code Rust's `std` reports for a failed call equals the one Go's `syscall` gets for
  its own call (both use `CreateFileW`/`CreateProcessW`/`GetFullPathNameW`, but with different
  flags in places, e.g. Go opens directories with `FILE_FLAG_BACKUP_SEMANTICS`; callers
  therefore only accept file/path-not-found on windows).
- darwin: the tables are Go's own (generated), but that a Rust `std` call meets the same errno
  as Go's call there was only reasoned, not run.
- windows `registry` (R2, ADR-032): `reads_the_registry` (a real `RegGetValueW` round trip,
  `cfg(windows)`) has not run (wine crashes in this container), nor the values gcpauth reads
  (`HARDWARE\DESCRIPTION\System\BIOS` `BIOSVendor` = `Google` and
  `SYSTEM\HardwareConfig\Current` `SystemProductName` on a GCE Windows VM).
- windows `filelock` (W2): `filelock::tests` (two handles: shared/exclusive conflicts on
  SQLite's lock bytes, `ERROR_NOT_LOCKED` on a second unlock; a mapped write and read of a
  byte another handle holds a shared lock on) compile for x86_64-pc-windows-gnu but have not
  run (wine aborts here).
- windows `os.Rename` (`osfile`): that `MoveFileExW` here fails and succeeds where Go's does
  (a cache file held open by another process, a read-only target).
- `Localize` on windows asks `RtlIsDosDeviceName_U` for names like `NUL.txt`; this crate
  assumes Windows' answer (a device) for every such name.
- Wave 9 B2 (ADR-022 update), none of it run yet: `osfile::read_file` on windows (a directory
  as `read <path>: Incorrect function.`), long-path renames (`\\?\` + `GetFullPathNameW`),
  `user` (`getpwuid_r` on darwin, `GetUserNameExW` and `GetUserProfileDirectoryW` on
  windows); gonet's windows resolver (hosts file, `GetAdaptersAddresses` DNS servers),
  Winsock dialer texts and `AF_UNIX`; gohttp's CryptoAPI verifier (`winverify.rs`: trusted,
  expired, wrong-name and unknown-root chains); goexec's `CreateProcessW` runner (exit codes,
  deadline kill, and the command line a `.bat`/`.cmd` driver receives: Rust's `std` wraps
  batch files in `cmd.exe /c` where Go hands `CreateProcessW` the file itself); lib/pq's
  `%APPDATA%\postgresql` files and windows user name.
