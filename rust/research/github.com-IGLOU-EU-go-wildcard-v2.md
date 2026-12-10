# github.com/IGLOU-EU/go-wildcard/v2

Researched 2026-12-10 against the module cache copy. All claims below were checked by
running code: a Go harness that calls the pinned library, plus a Rust harness comparing the
candidate crates with a dump of the Go results (details under "Evidence").

## 1. Version pinned and call sites

- Version: `v2.1.1` (`go.mod:9`; `go.sum:67-68`, `h1:ZrH6+wwNQoHvYVfAjaXNHSnAm9p13XwCB7d4LslY1eM=`).
  The upstream `go.mod` retracts v2.1.0 because `MatchFromByte` returned true for every pattern
  that starts with `*`. tbls only calls `Match`, so that bug never affected it.
- Source read: `$(go env GOMODCACHE)/github.com/!i!g!l!o!u-!e!u/go-wildcard/v2@v2.1.1/`
  (`wildcard.go`, `wildcard_match.go`, which is generated from `source/wildcard_match.go`, and `source/wildcard_match_test.go`).

tbls only calls `wildcard.Match(pattern, s)`. It never calls `MatchByRune` or `MatchFromByte`.

| Call site | What is matched | Used by |
|---|---|---|
| `schema/filter.go:177` (`matchLabels`) | `include labels` pattern vs. a table or column label name | `matchTableOrColumnLabels` (`schema/filter.go:162`) to `SeparateTablesThatAreIncludedOrNot` (`schema/filter.go:60`) |
| `schema/filter.go:187` (`matchLength`) | `include`/`exclude` pattern vs. `t.Name` / `f.Name`; returns `len(strings.ReplaceAll(v,"*",""))` as specificity | tables `schema/filter.go:58-59`, functions `schema/filter.go:204-205` |
| `schema/schema.go:268` (`MatchTablesByName`) | `NormalizeTableName(pattern)` vs. `NormalizeTableName(t.Name)` | viewpoint `tables:` in `config/config.go:558` |
| `config/config.go:842` (`matchLength`, copied from schema) | wrapped by `match` (`config/config.go:936-939`) | every lint rule's `exclude`, `excludeTables` and global `lintExclude`: `config/lint.go:65,68,111,114,119,163,166,171,215,218,223,267,270,275,318,321,365,368,420,423,460,465,509,512,559,568,624,627,690,694` |
| `cmd/ls.go:94` | `tbls ls` positional patterns vs. `t.Name` | `tbls ls [PATTERN...]` |

## 2. Semantics tbls depends on (each claim with its source)

Paths are relative to the module directory `go-wildcard/v2@v2.1.1/`.

1. **Operators.** There are three, as documented: `*` matches zero or more, `?` matches zero or one, `.` matches exactly one
   (`wildcard.go:13-16`, README "Features"). Every other byte must match itself (`wildcard.go:18`).
2. **`.` is a wildcard, not a literal.** There is a bare `case '.':` that never compares
   (`wildcard_match.go:30-31`). So `Match("public.users", "publicXusers") == true`. This matters
   because tbls table names are qualified as `schema.table` (`drivers/postgres/postgres.go:140`),
   `NormalizeTableName` builds `schema.name` (`schema/schema.go:234-239`), and lint targets
   are `table.column` (`config/lint.go:118`). Every dot in a user's pattern is "any one byte".
3. **No escaping and no other metacharacters.** There is no escape handling anywhere in
   `wildcard_match.go`, so `\`, `[ ]`, `{ }` and `/` are plain literals. Verified results:
   `Match("\\*","*")=false`, `Match("[ab]","a")=false`, `Match("{a,b}","a")=false`, and
   `Match("a/*","a/b/c")=true`, because `*` crosses `/`. The README warns that there is no `FNM_FILE_NAME`
   equivalent. **A literal `*`, `?` or `.` cannot be written in a pattern.**
4. **Case-sensitive.** The comparison is `pattern[patternIndex] != s[sIndex]` on raw bytes
   (`wildcard_match.go:45`). The upstream test `source/wildcard_match_test.go:57` expects a mismatch
   when only the case differs. Verified: `Match("USERS","users")=false`.
5. **Byte-wise, not rune-wise.** `Match` works on bytes (`wildcard.go:23-25`, `wildcard_match.go:7-12`).
   `.` and `?` each consume a single byte. With `é` (2 bytes): `Match(".","é")=false`,
   `Match("..","é")=true`, `Match("?","é")=false`. `MatchByRune` would give the opposite,
   but tbls does not call it.
6. **Empty pattern.** `pattern == ""` matches only `s == ""` (`wildcard.go:27-29`; tests
   `wildcard_test.go:24-25`).
7. **Fast paths.** `pattern == "*"` matches anything, including `""`. `s == pattern` is true before any
   wildcard logic runs (`wildcard.go:30-32`). Patterns with a trailing `*`/`?` match an empty remainder
   (`wildcard_match.go:74-88`), so `Match("*","")`, `Match("?","")` and `Match("??","")` are true,
   and `Match(".","")` is false (`source/wildcard_match_test.go:24-37`).
8. **`?` is NOT a true "zero or one". This is the biggest trap.** The matcher always lets `?`
   consume one byte (`wildcard_match.go:32-36`). It only goes back to the zero-length case
   (a) when a later *literal* mismatches (`wildcard_match.go:46-51`), and it keeps only one `?`
   position, which it clears after one retry or when the next literal differs from the byte the `?`
   took (`wildcard_match.go:63-66`); or (b) when the `?` is trailing (`wildcard_match.go:79-84`).
   It never goes back when the *string* runs out. Verified with the pinned library:
   - `Match("?a","a")=false` (a regex `^.?a$` gives true)
   - `Match("a?a","aa")=false` (regex: true)
   - `Match("??a","a")=false`, `Match("??a","ba")=false` (regex: true)
   - `Match("user?","user")=true` and `Match("user?","users")=true` (trailing `?` works)
   - `Match("?ab","aab")=true`, `Match("?a","aa")=true`
   Exhaustive comparison with the regex semantics (`*`→`.*`, `?`→`.?`, `.`→`.`): over patterns up to length 5 built from
   `{a,b,*,?,.}` and strings up to length 5 built from `{a,b}`, there are **6,532 disagreements, all on patterns
   containing `?`, all false negatives** (Go says false where the regex says true). Go never
   matches where the regex does not.
9. **`*` and `.` are exact.** Over patterns up to length 6 built from `{a,b,*,.}` and strings up to length 6, `Match` agrees
   with the regex semantics in every case (0 mismatches). It uses single-star backtracking
   (`wildcard_match.go:20-26,37-42,53-58`), which is correct for `*`-only globs.
10. **Specificity (tbls-side, not the library).** `matchLength` returns the **byte** length of the
    pattern with every `*` removed, so `?` and `.` count as 1 each. It returns the **first** pattern in list order that matches,
    not the most specific one (`schema/filter.go:185-192`, `config/config.go:840-847`). When both an include and an
    exclude pattern match, the code excludes only if `li < le` (`schema/filter.go:63,208`), so **ties go to include**.
    That contradicts README "Filter logic" ("equally or less specific than exclude, exclude wins"). Port the code, not the README.

## 3. Rust crates

Candidate crates downloaded from crates.io (sources at `~/.cargo/registry/src/*/`). Each was
compared with 246,078 `(pattern, s, Go result)` rows produced by the pinned Go library
(patterns up to length 5 built from `{a,b,*,?,.}`, strings up to length 5 built from `{a,b}`).

| Crate | Version | Fit | Mismatches vs Go | Why |
|---|---|---|---|---|
| **custom port (transliteration of `matchByString`, ~40 lines)** | n/a | **good (exact)** | **0** | Same algorithm, same byte-wise behaviour, same `?` quirks |
| `wildmatch` | 2.7.0 | partial | 58,045 | `WildMatchPattern::<'*','.'>` matches Go exactly on `?`-free ASCII patterns (0 mismatches). But it treats `?` as a literal, works per `char` instead of per byte, and has a case-insensitive mode that tbls never uses. The default `WildMatch` (`'*','?'`) gets `.` wrong: `.` is a literal and `?` matches exactly one char (`wildmatch-2.7.0/src/lib.rs:43`, README) |
| `wildcard` (Cloudflare) | 0.3.0 | partial | 58,045 | With `with_one_metasymbol(b'.')` and `without_escape()`, it is byte-wise and equivalent to Go on `?`-free patterns. It has no zero-or-one operator, and by default it treats `\` as an escape and `?` as exactly one (`wildcard-0.3.0/src/lib.rs:214-255`, README) |
| `glob-match` | 0.2.1 | none | 58,045 + more | It is a path glob: `*` does not cross `/` (`glob_match("a/*","a/b/c")=false`), and `[..]`, `{a,b}`, `**` and `\` escapes are special. `?` matches exactly one char and `.` is a literal (README "Syntax") |
| `regex` (translating `.`→`.`, `?`→`.?`) | n/a | none | 6,532 | It implements the *documented* semantics, not the real ones: it is more permissive on `?` (see §2.8) |

### Concrete inputs where the outputs differ (Go = the result to reproduce)

| pattern | s | Go `Match` | custom port | `wildmatch<'*','.'>` | `WildMatch` (default) | `glob-match` |
|---|---|---|---|---|---|---|
| `public.users` | `publicXusers` | true | true | true | **false** | **false** |
| `user?` | `user` | true | true | **false** | **false** | **false** |
| `user?` | `users` | true | true | **false** | true | true |
| `?a` | `a` | false | false | false | false | false |
| `a?a` | `aa` | false | false | false | false | false |
| `*` | `a/b` | true | true | true | true | **false** |
| `a/*` | `a/b/c` | true | true | true | true | **false** |
| `\*` | `\*` | true | true | true | true | **false** |
| `[ab]` | `[ab]` | true | true | true | true | **false** |
| `{a,b}` | `{a,b}` | true | true | true | true | **false** |
| `..` | `é` | true | true | **false** | false | false |
| `.` | `é` | false | false | **true** | false | false |
| `?` | `é` | false | false | false | **true** | false |
| `USERS` | `users` | false | false | false | false | false |
| `` | `` | true | true | true | true | true |
| `` | `a` | false | false | false | false | false |

(A regex/"ideal" matcher would return true for `?a`/`a`, `a?a`/`aa`, `.`/`é` and `?`/`é`.)

**Recommendation: a custom byte-wise transliteration, fit good.** No published crate has a
zero-or-one `?`, let alone Go's partial-backtracking version of it. `wildmatch::WildMatchPattern<'*','.'>` is
only acceptable if the project decides (in DECISIONS.md) to reject or not support `?` *and* all names are ASCII.
The verified Rust port:

```rust
/// Byte-exact port of go-wildcard v2.1.1 `Match` (wildcard.go:26-35 + wildcard_match.go:7-89).
pub fn go_wildcard_match(pattern: &str, s: &str) -> bool {
    if pattern.is_empty() { return s.is_empty(); }
    if pattern == "*" || s == pattern { return true; }
    let p = pattern.as_bytes(); let s = s.as_bytes();
    let (plen, slen) = (p.len() as isize, s.len() as isize);
    let (mut pi, mut si, mut last_star, mut last_q): (isize, isize, isize, isize) = (0, 0, 0, 0);
    let mut q_byte: u8 = 0;
    let mut star: isize = -1; let mut q: isize = -1;
    loop {
        if si >= slen { break; }
        if pi >= plen {
            if star != -1 { pi = star + 1; last_star += 1; si = last_star; continue; }
            return false;
        }
        match p[pi as usize] {
            b'.' => {}
            b'?' => { q = pi; last_q = si; q_byte = s[si as usize]; }
            b'*' => { star = pi; last_star = si; pi += 1; continue; }
            c => {
                if c != s[si as usize] {
                    if q != -1 { pi = q + 1; si = last_q; q = -1; continue; }
                    if star != -1 { pi = star + 1; last_star += 1; si = last_star; continue; }
                    return false;
                }
                if q != -1 && q_byte != s[si as usize] { q = -1; }
            }
        }
        pi += 1; si += 1;
    }
    while pi < plen {
        match p[pi as usize] {
            b'*' => pi += 1,
            b'?' => { if si >= slen { si -= 1; } pi += 1; }
            _ => break,
        }
    }
    pi == plen
}
```

Note: in `checkPattern` (`wildcard_match.go:79-84`), `sIndex--` can make `sIndex`
negative. That is harmless because `sIndex` is never read again, but it is why the port uses `isize`
instead of `usize` (with `usize` it would underflow and panic in debug builds).

## 4. Port guidance

- Implement one `fn go_wildcard_match(pattern: &str, s: &str) -> bool` as the byte-wise transliteration
  above. Do not use `wildmatch`/`glob-match`/`regex`. Copy the upstream cases from
  `source/wildcard_match_test.go:24-82` and `wildcard_test.go:24-31` as unit tests, and add the trap rows
  from the table above.
- Keep the two fast paths (`""`, `"*"`, `s == pattern`) in the same order as `wildcard.go:27-32`.
- Work on `as_bytes()`. Never on `chars()`: `.`/`?` against multi-byte names (for example Japanese
  table or column names) must consume one byte, as in Go.
- Do not "fix" `?`. `?a` must not match `a`. Record a `rules` entry so nobody replaces it with
  a regex later.
- Treat `.` as a wildcard everywhere, including in `schema.table` and `table.column` patterns. There is no
  escaping, and `\`, `[`, `{` and `/` are literals. `*` crosses `.` and `/`.
- Case-sensitive. No Unicode normalization.
- Specificity: `pattern.replace('*', "").len()` (bytes) from the **first** matching pattern in list
  order. Exclude only when `li < le` (strictly less), so ties go to include (`schema/filter.go:63,208`), even though the README says otherwise.
- Adjacent Go aliasing trap, to keep identical: `append(opt.Include, s.NormalizeTableNames(opt.Include)...)`
  (`schema/filter.go:52-53,198-199`). `NormalizeTableNames` rewrites the slice in place (`schema/schema.go:241-246`),
  so the combined list is the *normalized* list twice, and `opt.Include`/`opt.Exclude` stay mutated for later
  callers. Verified: input `["users","*_log"]` with current schema `public` gives
  `[public.users public.*_log public.users public.*_log]`. Normalization only applies to postgres/redshift
  and only to names without a literal `.` (`strings.Contains`, not a wildcard check).
- `tbls ls` (`cmd/ls.go:92-98`) appends a table once for each pattern it matches, so duplicates in the output are
  expected and must be kept.

## Evidence (scratch harnesses, not committed)

- Go: an exhaustive comparison of `wildcard.Match` with a regex built from the documented semantics. It found 0 mismatches for
  `{a,b,*,.}` up to length 6 and 6,532 mismatches (all false negatives, all involving `?`) for `{a,b,*,?,.}` up to length 5.
- Rust: the transliteration above against a dump of 246,078 Go results gave 0 mismatches. `wildmatch<'*','.'>` gave 0
  mismatches on `?`-free patterns.
