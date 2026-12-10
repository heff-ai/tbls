# github.com/samber/lo -> Rust

Research for the tbls Go->Rust port. Primary sources: the lo source in the Go module cache
(`/root/go/pkg/mod/github.com/samber/lo@v1.53.0`, abbreviated `lo/`), the tbls tree, and the
itertools crate source downloaded from crates.io (`itertools-0.15.0.crate`, latest in the crates.io
index on 2026-12-10). "Observed" outputs come from a probe program built against lo v1.53.0 with
the go1.27.3 toolchain (the toolchain tbls' go.mod:3 pins).

## 1. Version and call sites

Pinned: `github.com/samber/lo v1.53.0` (go.mod:39, go.sum:396-397). lo's only dependency is
`golang.org/x/text` (lo/go.mod), used by its string helpers, which tbls does not call.

tbls calls six functions, 20 call sites, all non-test code:

| Function | File:line | Element type | Use |
|---|---|---|---|
| `Contains` | schema/schema.go:631 | `string` | is column `name` in the hide list |
| `Contains` | config/config.go:334 | `string` | `ER.Format` in `SupportERFormat` (`png jpg svg mermaid`, config.go:31) |
| `Contains` | config/config.go:865 | `string` | detectCardinality: each constraint column is in the relation's columns |
| `Contains` | ddl/ddl.go:93 | `string` | drop CTE names (`WITH x`) from referenced tables |
| `Contains` | drivers/sqlite/sqlite.go:400 | `string` | drop FTS3/FTS4 shadow tables |
| `Contains` | drivers/clickhouse/clickhouse.go:208, :297 | `string` | skip columns / indexes of filtered tables |
| `ContainsBy` | schema/filter.go:93, :95 | `*Table`, by `Name` | build `includes2` without name duplicates |
| `ContainsBy` | schema/filter.go:105 | `*Table`, by `Name` | drop excludes already included |
| `ContainsBy` | schema/schema.go:50 | `*Label`, by `Name` | `Labels.Contains(name)` |
| `Uniq` | schema/schema.go:630 | `string` | `Uniq(append(DefaultHideColumns, hideColumns...))` |
| `Uniq` | ddl/ddl.go:98 | `string` | `ParseReferencedTables` result (called from drivers mysql:573, postgres:383, sqlite:443, mssql:104, bq:92) |
| `Uniq` | cmd/root.go:259 | `string` | `filepath.SplitList($PATH)` |
| `Uniq` | cmd/root.go:291 | `string` | external subcommand names, after `sort.Strings` |
| `Map` | config/config.go:501, :519 | `*Table` -> `string` | table names |
| `Difference` | config/config.go:519 | `string` | viewpoint groups: tables left ungrouped, and group tables already taken |
| `Without` | output/md/md.go:785 | `*Table` (pointer identity) | viewpoint "nogroup" tables |
| `Without` | output/dot/dot.go:114 | `*Table` (pointer identity) | viewpoint "nogroup" tables |

Imports: schema/filter.go:9, schema/schema.go:15, config/config.go:19, ddl/ddl.go:8,
output/md/md.go:21, output/dot/dot.go:13, drivers/sqlite/sqlite.go:14,
drivers/clickhouse/clickhouse.go:13, cmd/root.go:38. No other lo package (`lo/parallel`,
`lo/mutable`) is imported.

## 2. Semantics tbls depends on

All six are plain linear loops over a slice with Go `==` (or the predicate). Nothing is
concurrent, nothing panics on nil, nothing sorts.

1. **Contains** (lo/intersect.go:5-13): linear scan, `collection[i] == element`, returns on the
   first hit. For `string`, `==` is byte equality: case-sensitive, no trimming, no Unicode
   normalization. A nil or empty slice returns `false` (observed `Contains(nil, "") == false`).
2. **ContainsBy** (lo/intersect.go:17-25): linear scan, returns `true` on the first element whose
   predicate is true; later elements are not visited. tbls' predicates compare `Name` only and have
   no side effects, so short-circuiting is not observable.
3. **Uniq** (lo/slice.go:223-237): keeps the **first** occurrence of each value, in input order
   (doc comment at slice.go:220-221). Uses a `map[T]struct{}` only as a seen set, so map iteration
   order never leaks into the output. Always returns a **non-nil** slice (`make(Slice, 0, len)`),
   even for nil input. Observed: `Uniq(nil)` is non-nil and marshals to `[]`;
   `Uniq(["b","a","b","","a",""]) == ["b","a",""]` (empty string is a normal value).
4. **Map** (lo/slice.go:45-53): `make([]R, len(collection))`, one call per element in order,
   passes the index (tbls ignores it). Nil input gives a non-nil empty slice (observed `[]`).
5. **Difference** (lo/intersect.go:209-229): returns `(left, right)`; `left` = elements of
   `list1` not in `list2`, `right` = elements of `list2` not in `list1`. Order of each input is
   kept, and **duplicates are not removed** (membership via `Keyify`, lo/slice.go:704-712, only
   builds the lookup set). Both results start as `Slice{}`, so they are never nil. Observed:
   `Difference(["a","b","a","c"], ["c","d","d"]) == (["a","b","a"], ["d","d"])`;
   `Difference(nil, nil)` gives two non-nil empties.
6. **Without** (lo/intersect.go:258-268): keeps every element of `collection` not present in
   `exclude`, in order; **does not dedup** the kept elements. Equality is Go `==`, which for
   `*schema.Table` is **pointer identity**, not name or value. Observed with
   `a=&T{"x"}, b=&T{"y"}, c=&T{"x"}`: `Without([a,b,a,c], a) == [b,c]` (c survives although
   `*c == *a`). Nil input gives a non-nil empty slice.

How the call sites lean on these:

- config/config.go:519-524: `right` (group tables not in the still-ungrouped list) non-empty is an
  error, formatted with `%v` of a `[]string`: `viewpoint group '<name>' has duplicate tables [t1 t2]`
  (space-separated inside brackets; observed `fmt.Printf("%v", []string{"x","y"}) == "[x y]"`).
  `tables = left` then carries the ungrouped tables, in schema order, into the next group.
- output/md/md.go:770-795 and output/dot/dot.go:94-118: `nogroup` starts as `v.Schema.Tables`
  and each group's tables are removed by pointer. The removed pointers come from
  `SeparateTablesThatAreIncludedOrNot` (schema/filter.go:48), which with the groups' zero
  `Distance` returns the very pointers in `v.Schema.Tables` (filter.go:57-73, 85-100), so pointer
  identity equals "same table in this schema". Order of `nogroup` is schema order.
- ddl/ddl.go:91-98: `result` is a nil `[]string` when no table is referenced; `Uniq` turns it into
  `[]string{}`. Callers only `range` over it, but any JSON bridge/recording of
  `ParseReferencedTables` sees `[]`, never `null`. Order is first appearance in the DDL
  (ddl_test.go:14-48, e.g. `["posts","comments","users"]` with `users` joined twice).
- schema/schema.go:630-631: the `Uniq` is semantically a no-op for the following `Contains`.
  `DefaultHideColumns` (schema.go:32) is a literal with len == cap == 4, so `append` either returns
  it unchanged (empty `hideColumns`) or allocates; the global is never mutated.
- cmd/root.go:259: `filepath.SplitList` keeps empty entries; observed
  `Uniq(SplitList("a::b:a:")) == ["a","","b"]`; the empty entry is skipped at root.go:261.
  cmd/root.go:290-291: `sort.Strings` then `Uniq` = sort + adjacent dedup (byte order).
- config/config.go:857-867 (detectCardinality): a constraint matches when lengths are equal and
  every constraint column `Contains` in the relation columns. This is **not** set equality (see
  trap T4).

## 3. Rust crates

| Need | Recommendation | Fit |
|---|---|---|
| Contains | std `<[T]>::contains` / `iter().any(|x| x == e)` | good (identical) |
| ContainsBy | std `iter().any(pred)` (short-circuits, lo also does) | good (identical) |
| Map | std `iter().map(..).collect::<Vec<_>>()` | good (identical) |
| Uniq | std `HashSet` seen-set + `filter`, or `itertools 0.15.0` `Itertools::unique()` | good |
| Difference | std: two `filter`s against a `HashSet`/slice | good |
| Without | std `Vec::retain` / `filter` | good, but see T2 for pointer identity |

Recommended: **std only**; optionally `itertools = "0.15.0"` (rust-version 1.63, Cargo.toml:14)
for `.unique()`. itertools 0.15.0 `unique()` (src/lib.rs:1669-1688, impl src/unique_impl.rs:111-129)
keeps the first occurrence, is stable ("returning the non-duplicate items in the order in which they
occur"), and needs `Clone + Eq + Hash`; same output as `lo.Uniq`. `indexmap 2.14.2` (already in the
local cargo registry) `IndexSet` also keeps first-insertion order, but is not needed. No crate is a
named "lo port" worth taking on for six one-liners.

Semantic traps and differences:

- **T1 `Vec::dedup` is not `lo.Uniq`.** std `Vec::dedup` and itertools `.dedup()` remove only
  *adjacent* duplicates. Input `["b","a","b"]`: `lo.Uniq` -> `["b","a"]`, `dedup` ->
  `["b","a","b"]`. Only cmd/root.go:291 (sorted first) may use `sort(); dedup()`. Likewise
  `sort_unstable(); dedup()` or collecting into `HashSet`/`BTreeSet` changes order:
  `["users","posts"]` (ddl_test.go:41-48) would come out `["posts","users"]` from a `BTreeSet`
  and in random order from a `HashSet`.
- **T2 `Without` on tables is pointer identity.** If Rust tables are values (`Vec<Table>`) and the
  port does `nogroup.retain(|t| !group.contains(t))` with derived `PartialEq`, two distinct tables
  with equal fields would both be removed, where Go removes only the exact pointer. If it compares
  by `name`, a schema with two tables of the same name (only possible from hand-written schema JSON)
  would lose both. Exact port: carry indices into `schema.tables` (or `Rc::ptr_eq`) and exclude by
  index. In practice (section 2) index == pointer == name for well-formed schemas.
- **T3 `Difference` and `Without` keep duplicates.** A port written as set difference
  (`HashSet::difference`, `BTreeSet`) drops duplicates and loses order:
  `Difference(["a","b","a","c"], ["c","d","d"])` must give `(["a","b","a"], ["d","d"])`, and the
  `right` list appears verbatim in the error message `... has duplicate tables [d d]`.
- **T4 detectCardinality is length + per-element `Contains`, not set equality.** Relation columns
  `["a","b"]`, UNIQUE constraint columns `["a","a"]`: Go marks the relation `ZeroOrOne`
  (both `a` are contained, lengths equal); `HashSet` equality (`{a,b} != {a}`) would not. Keep the
  loop: `cols.len() == c.columns.len() && c.columns.iter().all(|cc| cols.contains(cc))`.
- **T5 nil vs empty.** Every lo function tbls uses returns a non-nil slice. A Rust `Vec` serializes
  as `[]` too, so this matches as long as the port does not model these results as `Option<Vec<_>>`
  (which would emit `null`). Watch `ParseReferencedTables` in the ddl-rs bridge: Go side always
  yields `[]` for "no tables".
- **T6 string equality.** Go `==` and Rust `String: Eq` are both byte equality; no
  `eq_ignore_ascii_case`, no trimming. `ER.Format = "SVG"` is rejected
  (`unsupported ER format: SVG`) and must stay rejected.
- **T7 `filepath.SplitList` differs from `str::split(':')`.** Go returns `[]` for an empty `$PATH`
  (observed `SplitList("") == []`); Rust `"".split(':')` yields one `""`. Both are skipped by the
  `TrimSpace == ""` check at cmd/root.go:261, so output is the same; use `std::env::split_paths`
  for the platform separator (it also yields one empty path for `""`).
- **T8 hashing is not an observable.** lo's maps are only seen-sets; no output order depends on Go
  map iteration, so `HashSet` (any hasher) is safe for membership as long as output is built by
  iterating the input slice.

Unrelated to lo but found at the call sites (relevant to replay):

- drivers/sqlite/sqlite.go:20 `shadowTables` is a package-level `var` appended to on every
  `Analyze` (sqlite.go:86-95) and never reset; a Rust port that scopes it per call differs only if
  one process analyzes several SQLite DSNs.
- output/dot/dot.go:96 `tables, _, err := ...` inside the loop shadows the outer `tables`; the
  template gets `nogroup` when it is non-empty, otherwise all `v.Schema.Tables` (dot.go:92, 116-118).

## 4. Port guidance

1. Do not add a dependency for lo; write a tiny `util` module with four functions and unit tests
   taken from the examples above: `uniq` (HashSet seen-set, first occurrence, input order),
   `difference` (two order-keeping filters, duplicates kept), `without` (retain, duplicates kept),
   and use `contains`/`any`/`map` from std directly. Add `itertools 0.15.0` only if the crate is
   already pulled in for something else; then `.unique()` is an exact `Uniq`.
2. Never replace `lo.Uniq` with `dedup()` unless the input was just sorted (only cmd/root.go:291).
3. Never use set types for `Difference`/`Without`/detectCardinality; keep slice order and
   duplicates.
4. For md/dot viewpoint groups, exclude group tables by index in `schema.tables` (the faithful
   analogue of pointer identity), not by derived `PartialEq` on `Table`.
5. Keep results as `Vec<T>` (never `Option<Vec<T>>`) so JSON is `[]` like Go.
6. Format the viewpoint duplicate-table error as `format!("[{}]", right.join(" "))` to match
   Go `%v`.
7. Membership checks on short lists (`SupportERFormat`, hide columns, CTE names) can be
   `slice.contains`; for long lists (clickhouse `filtered`, sqlite shadow tables) a `HashSet` is
   fine since only membership is observed.
