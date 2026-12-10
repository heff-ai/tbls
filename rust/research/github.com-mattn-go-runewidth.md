# github.com/mattn/go-runewidth: research for the tbls Go->Rust port

Sources used: the dependency source in the Go module cache
(`/root/go/pkg/mod/github.com/mattn/go-runewidth@v0.0.31`, below `RW/`), its grapheme
dependency (`/root/go/pkg/mod/github.com/clipperhouse/uax29/v2@v2.2.0`, below `UAX/`),
tablewriter (`/root/go/pkg/mod/github.com/olekukonko/tablewriter@v0.0.5`, below `TW/`), and the
Rust crate source in the cargo registry (`~/.cargo/registry/src/*/unicode-width-0.2.3`, below `UW/`).
Every "Go = x / Rust = y" number below was measured, not inferred. A Go probe linked against
go-runewidth v0.0.31 + uax29 v2.2.0 and a Rust probe linked against unicode-width 0.2.3 were run on
the same inputs, plus a full sweep over every scalar value U+0000..U+10FFFF (surrogates excluded),
one code point per string.

## 1. Version pinned and call sites

- `go.mod:33` `github.com/mattn/go-runewidth v0.0.31` (direct). `go.sum:353-355`. The v0.0.9 go.mod
  line comes from tablewriter's requirement. MVS selects v0.0.31.
- Its own dependency: `github.com/clipperhouse/uax29/v2 v2.2.0` (`go.mod:98`, indirect; `RW/go.mod`).
  It is used for grapheme clusters and is built from Unicode **15.0.0** data (`UAX/graphemes/trie.go:4`).
- Width tables are generated from Unicode **17.0.0** EastAsianWidth.txt and emoji-data.txt
  (`RW/script/generate.go:299,307`). Joiner table: union of GraphemeBreakProperty 17.0.0 and 15.0.0
  (`RW/script/generate.go:315-320`).

Direct call sites in tbls (non-test):

| file:line | call | purpose |
|---|---|---|
| `output/md/md.go:803` | `runewidth.StringWidth(m.config.MergedDict.Lookup(name))` | length of the `---` separator under a (dictionary-translated) column header when `adjust` is on (`adjustColumnHeader`) |
| `output/md/md.go:972` | `runewidth.StringWidth(r.Replace(data[i][j]))` | max column width in `adjustTable`. The cell is measured **after** replacing `\r\n`, `\n`, `\r` with `<br />` (md.go:968) |
| `output/md/md.go:983` | `runewidth.FillRight(r.Replace(data[i][j]), w[j])` | right-pad every cell except row 1, which becomes `strings.Repeat("-", w[j])` (md.go:980-981) |
| `cmd/coverage.go:78,80` | `runewidth.StringWidth("All tables")`, `StringWidth(t.Name)` | column width for `tbls coverage` text output (`maxWidth = max(10, len+1)`) |
| `cmd/coverage.go:95,96,98` | `runewidth.FillRight(...)` | pad "Table", "All tables" and each table name |

Test call sites: `output/md/md_test.go:12,268,270` (`TestAdjustTableEastAsianWidth`, md_test.go:259-275,
asserts every cell in a column has equal display width for `ユーザー`/`説明`).

Transitive call site: `cmd/ls.go:63-88` uses `tablewriter` v0.0.5 (`go.mod:36`), which measures
cells with `runewidth.StringWidth` after stripping ANSI SGR/EL escapes:
`TW/util.go:18-22` (`DisplayWidth`), padding at `TW/util.go:66,78,88`, column width at
`TW/table.go:913,939`. tbls disables auto-wrap (`cmd/ls.go:64`), so `TW/wrap.go` (also runewidth)
is not reached. tbls `ls` replaces CR/LF in comments with spaces (`cmd/ls.go:77`) but **not tabs**.

Paths exercised by the recordings: `make doc`/`make testdoc` run `-j` (adjust) against Postgres
into `sample/adjust` (`Makefile:63,90`). They also run `testdata/dict_test_tbls.yml`
(`format.adjust: true`, `testdata/dict_test_tbls.yml:3`) against MySQL into `sample/dict`
(`Makefile:67,93`). `sample/dict` is the only golden output with non-ASCII in an adjusted table:
Japanese katakana/kanji headers (all EAW=W, width 2) and U+00A0. Commit `8b959fd` regenerated it when
tbls switched from rune-count padding to `runewidth.FillRight` (PR #856).

## 2. Semantics tbls depends on (with sources)

API used: only the package-level `StringWidth` and `FillRight`. Both go through `DefaultCondition`
(`RW/runewidth.go:957-960, 987-990`).

### 2.1 East Asian Ambiguous mode is chosen at process start from the environment
- `init()` calls `handleEnv()` (`RW/runewidth.go:72-77`).
- `handleEnv` (`RW/runewidth.go:153-167`): if `RUNEWIDTH_EASTASIAN` is non-empty, EA = (value == `"1"`)
  exactly. `"true"`, `"yes"` and `"2"` all mean **false**. If it is unset or empty, EA = `IsEastAsian()`.
- `IsEastAsian` on Linux/macOS (`RW/runewidth_posix.go:102-120`): first non-empty of `LC_ALL`,
  `LC_CTYPE`, `LANG`. `C`, `POSIX`, `C.*` and `C-*` give false (line 112-117). Otherwise `isEastAsian`
  (line 75-99):
  - Charset suffix `@cjk_narrow` gives false (line 82).
  - A CJK language (`ja`/`ko`/`zh`) with no charset gives true (line 92-96).
  - Otherwise true iff the charset's max byte length is > 1 (table in `mblen`, line 11-24) and
    (the charset does not start with `u`, or the language is CJK) (line 98).
  - So `ja_JP.UTF-8` gives **true** and `en_US.UTF-8` gives false.
  - Measured: `LANG=ja_JP.UTF-8`, `ja_JP`, `zh_CN.GBK`, `ko_KR.EUC-KR`,
    `LC_CTYPE=ja_JP.UTF-8 LANG=en_US.UTF-8` and `RUNEWIDTH_EASTASIAN=1 LANG=C` all give EA.
    `LC_ALL=C LANG=ja_JP.UTF-8`, `ja_JP.UTF-8@cjk_narrow`, `C.UTF-8`,
    `RUNEWIDTH_EASTASIAN=true LANG=ja_JP.UTF-8` and an empty env give non-EA.
- Windows (`RW/runewidth_windows.go`): `WT_SESSION` set gives false. Otherwise EA iff the console output
  code page is 932/51932/936/949/950. js/appengine are always false.
- `StrictEmojiNeutral` stays `true` (`RW/runewidth.go:21,32-35`). tbls never changes it.

### 2.2 Per-rune width (`RW/runewidth.go:268-300`, LUT equivalents at 79-111 and 321-356)
- Width 0: C0 controls U+0000-001F (**including TAB, LF, CR**), DEL and C1 U+007F-009F, U+00AD
  (line 271-276, and the ASCII fast path at 596, 618).
- Non-EA, >= U+0300: in `zerowidth` = `combining` ∪ `nonprint` gives 0. In `doublewidth` (EAW W/F)
  gives 2. Everything else gives 1 (line 280-287).
- `combining` = UCD lines whose comment says COMBINING, `# Mn`, `# Me`, or VARIATION SELECTOR
  (`RW/script/generate.go:93-100`). **Spacing marks (Mc) are 1 cell** (comment at generate.go:90-92).
  Hangul Jungseong/Jongseong U+1160-11FF are **not** zero (they are Lo, EAW N).
- `nonprint` (`RW/runewidth.go:362-369`): U+061C, 070F, 180B-180E, 200B-200F, 2028-202E, 2060-2064,
  2066-206F, D800-DFFF, FEFF, FFF9-FFFB, FFFE-FFFF, 13430-1343F, 1BCA0-1BCA3, 1D173-1D17A, E0001.
  Tag characters U+E0020-E007F are **not** in it (width 1 alone).
- EA mode: `ambiguous` and `doublewidth` give 2, with zero-width winning on overlap
  (`makeWidthTable`, line 210-240; `initStrictWidthLUTLow` line 106-110).
  - The `ambiguous` table (`RW/runewidth_table.go:174-226`) **includes Greek U+0391-03C9, Cyrillic
    U+0401/0410-044F/0451, Latin letters above U+017F such as U+01CE, U+0251, and modifier letters
    U+02C7-02DF**, plus PUA and U+FFFD.
  - Ambiguous Latin **letters in U+0080-017F** (é, ü, ß, æ...) are split into `ambiguousLatin`
    (generate.go:111-127) and stay 1 cell even in EA mode (doc at `RW/runewidth.go:937-945`).
    Non-letters there (`° ± × ÷ ¨ ´ ¸`) are 2 in EA.
- Emoji with EAW=N (e.g. U+2764, U+263A, U+2600) are 1 because StrictEmojiNeutral=true
  (line 296-298 never fires).

### 2.3 String width (`RW/runewidth.go:593-638`)
- A 1-byte string that is a lone byte >= 0x80 is measured as U+FFFD, which is Ambiguous: 1, or 2 in EA
  (line 598-603). Invalid bytes elsewhere decode to U+FFFD **per byte**. Measured: `"\xe3\x81"`
  (truncated 3-byte sequence) = 2 non-EA / 4 EA, and `"a\xffb"` = 3 / 4.
- ASCII fast path: count bytes in 0x20..0x7E (line 613-622).
- If no rune can join a cluster (`isJoiner`, line 508-517: GBP Extend/ZWJ/SpacingMark/Prepend/RI/Hangul
  L,V,T,LV,LVT, plus CR and U+FFFD), the result is the plain sum of rune widths (line 628-631, 643-652).
- Otherwise the string is split into UAX#29 grapheme clusters (uax29 v2.2.0 = Unicode 15.0) and
  `graphemeWidth` is summed (line 632-637). `graphemeWidth` (line 557-574) works as follows:
  - Runes before the first "glyph starter" are summed normally.
  - From the first glyph starter on, the sum is **capped at 2**.
  - Glyph starters (`startsGlyph`, line 578-590) are Hangul jamo U+1100-11FF, U+A960-A97F,
    U+AC00-D7FF, regional indicators, and anything in the Extended_Pictographic `emoji` table.
  - Consequences: ZWJ sequences, skin tones, flags and tag sequences give 2. `A`+U+1F3FD gives 3
    (no starter before the modifier, so it is summed). VS16 (U+FE0F) is zero width and does **not**
    widen a narrow base: `❤️` gives 1. A keycap `#️⃣` gives 1. ZWJ alone or between letters gives 0.
- `ZeroWidthJoiner` flag is a no-op (line 23-29).

### 2.4 FillRight (`RW/runewidth.go:922-929`)
`s + " " * (w - StringWidth(s))` when positive, otherwise `s` unchanged. It never truncates, and
it pads with ASCII spaces only.

## 3. Rust crate candidates

### unicode-width 0.2.3 (latest on crates.io, updated 2026-10-28; Unicode 18.0.0, `UW/src/gen/tables.rs:15`)
**Fit: partial.** It works for CJK/kana/hangul syllables and common ZWJ/flag emoji, which covers all
characters currently present in `sample/dict` and `sample/adjust`. It is **not** byte-compatible
with go-runewidth.

Key API facts:
- `UnicodeWidthStr::width` / `width_cjk` (`UW/src/lib.rs:239-269`). `cjk` is a default feature.
- `UnicodeWidthChar::width` returns `None` for controls (`UW/src/lib.rs:204-211`, `UW/src/lookup.rs:50-66`).
- In **str** width, controls count as **1** (`UW/src/lookup.rs:109-114`; `"\r\n"` = 1, `UW/src/lib.rs:57`).

Measured differences (Go non-EA / Go EA vs Rust `width()` / `width_cjk()`):

| Input | Go | Rust | Cause |
|---|---|---|---|
| `"\t"`, `"\n"`, U+0000-001F, U+007F-009F | 0 / 0 | 1 / 1 | controls are 0 in Go and 1 in Rust str width (UW lookup.rs:109-114) |
| `"A\tB"` | 2 | 3 | same (TAB in a comment shifts `ls` and adjust columns) |
| `"\r\n"` | 0 | 1 | UW lib.rs:57 |
| `"\rA"` | 1 | 2 | CR is a control |
| `"\x1b[31mA"` (raw ESC in data) | 5 | 6 | ESC is 0 in Go |
| U+2028, U+2029 | 0 | 1 | Go `nonprint` |
| U+FFF9-FFFB, U+FFFE-FFFF, U+13430-1343F | 0 | 1 | Go `nonprint` |
| U+2764 U+FE0F `❤️`, U+263A U+FE0F, U+2600 U+FE0F, U+1F5E8 U+FE0F, U+1F321 U+FE0F, U+1F6E5 U+FE0F | 1 / 1 | 2 / 2 | Rust: emoji presentation sequence = 2 (UW lib.rs:61). Go: VS16 is zero width with no widening |
| U+2122 U+FE0F `™️`, U+1F170 U+FE0F, U+2642 U+FE0F | 1 / 2 | 2 / 2 | same |
| `#️⃣` U+0023 U+FE0F U+20E3, `1️⃣` | 1 / 1 | 2 / 2 | keycap = emoji presentation seq in Rust |
| U+231A U+FE0E (watch + text VS) | 2 / 2 | 1 / 2 | Rust text presentation sequence (UW lib.rs:62-64) |
| U+0644 U+0627 (Arabic lam-alef) | 2 | 1 | Rust Arabic ligature rule (UW lib.rs:73) |
| U+05D0 U+200D U+05DC | 2 | 1 | Rust Hebrew ligature rule |
| U+17D2 U+1780 (Khmer coeng) | 1 | 0 | Rust Khmer rule |
| U+1100 U+1100 U+1161 (L L V) | 2 | 4 | Go caps a Hangul cluster at 2. Rust sums (L=2, L=2, V=0) |
| U+1160-11FF, U+D7B0-D7C6, U+D7CB-D7FB (lone Hangul V/T jamo), U+3164, U+FFA0 | 1 | 0 | Rust: Hangul V/T and Default_Ignorable are 0 (UW lib.rs:99-105) |
| U+302E-302F, U+16FF0-16FF1 (Mc) | 2 | 0 | |
| ~40 spacing marks that are Grapheme_Extend, e.g. U+09BE, U+0BBE, U+0CC0, U+0D3E, U+1B35, U+111C0, U+1133E | 1 | 0 | Go: Mc is 1. Rust: Grapheme_Extend is 0 |
| U+0605, U+0890-0891, U+08E2 (prepended concatenation marks), U+0D4E, U+111C2-3, U+11A84-89, U+11F02, U+A8FA | 1 | 0 | Rust Prepend/caret rule (UW lib.rs:106-114) |
| U+E0020-E007F (tags, alone), U+E0000, U+E0002-E001F, U+E0080-E00FF, U+E01F0-E0FFF, U+2065, U+FFF0-FFF8 | 1 | 0 | Rust Default_Ignorable |
| U+0CF3, U+2D7F | 0 | 1 | |
| U+17A4 | 1 | 2 | Rust special case (UW lib.rs:96-97) |
| U+17D8 | 1 | 3 | Rust special case (UW lib.rs:98) |
| Unicode 18 additions, e.g. U+18E00-19191, U+1FA8B-1FA8D, U+1FAF9-1FAFA, U+1F6D9, U+1F7DA, U+1B123-1B128 | 1 | 2 | Unicode 17 (Go tables) vs 18 (crate) |
| EA only: Greek α U+03B1, Cyrillic Ж U+0416, U+01CE, U+0251, U+02C7, U+2113, U+2126, U+212B, U+207F | 2 | 1 | Rust excludes General_Category Letter/Modifier_Symbol from ambiguous (UW lib.rs:123). Go doesn't (above U+017F) |
| EA only: `¨ ´ ¸` U+00A8/B4/B8, U+02C4, U+02D8-02DF | 2 | 1 | Modifier_Symbol excluded in Rust |
| EA only: U+0387, U+2150-2152, U+2155-215A, U+219A-219B, U+21AE, U+21CE-21CF, U+2204, U+2209, U+220C, U+2224, U+2226, U+2241, U+2249, U+2262, U+2270-2271, U+2284-2285, U+2288-2289, U+24EA, U+2574, U+2616-2617, U+2780-2793, U+1F10B-1F10C | 1 | 2 | Rust also uses Line_Break=AI and canonical decompositions (UW lib.rs:117-123) |
| EA only: `<` U+0338 | 1 | 2 | UW lib.rs:87 |
| Invalid UTF-8 (`"\xe3\x81"`) | 2 / 4 | n/a, since `&str` must be valid. `String::from_utf8_lossy` gives one U+FFFD, so 1 / 2 | Go counts one U+FFFD per bad byte |

Totals from the exhaustive single-code-point sweep: **5,290** differing scalars in non-EA mode
(102 ranges, 484 of them assigned in Unicode 15.1) and **5,489** in EA mode (156 ranges).

Inputs that **agree** (all measured): ASCII, `ユーザー` 8, `説明` 4, hiragana/katakana/fullwidth forms,
halfwidth katakana 1, Hangul syllables and well-formed L+V(+T) 2, `e`+U+0301 1, lone combining 0,
U+00AD 0, U+200B/200D/2060/FEFF/FE0F/FE0E alone 0, U+1F600/1F44D 2, skin-tone sequences 2,
ZWJ families 2, flags 2, a lone RI 1, England tag flag 2, `A`+U+1F3FD 3, U+2019 1 / 2, `°` 1 / 2,
PUA 1 / 2, U+FFFD 1 / 2, Latin `ü é` 1 / 1, CJK Ext B 2, Devanagari conjuncts 2.

### Other crates
- `unicode-display-width` 0.3.0 (2023, Unicode 15.1, grapheme-based). It has no CJK/ambiguous mode
  and its own emoji rules. **Fit: none** for EA parity.
- `wcwidth` (2019, unmaintained). **Fit: none.**
- There is no Rust port of go-runewidth on crates.io (`crates.io/api/v1/crates/runewidth` returns
  "does not exist").
- `unicode-segmentation` 1.14.0 (2026-12-08) is the grapheme segmenter to pair with a hand port. Its
  Unicode version is newer than uax29 v2.2.0 (15.0). The difference only matters for clusters that
  contain a glyph starter (emoji/RI/Hangul), and those rules have been stable since Unicode 11.

### Recommendation
For replay parity, use a **small in-tree port of go-runewidth v0.0.31's StringWidth/FillRight**:
- Tables: `combining`, `nonprint`, `doublewidth`, `ambiguous`, `emoji`, `joiner`, copied mechanically
  from `RW/runewidth_table.go` and `RW/runewidth.go:362-369`.
- Logic: about 150 lines of Rust.
- Segmentation: **unicode-segmentation** for clusters.

Use **unicode-width 0.2.3** only if the team accepts the documented divergences, which are none for
the current sample outputs. If you use it anyway, wrap it so that controls/nonprint count as 0 and
VS16 never widens. That still leaves the Hangul, Mc and EA-letter differences above.

## 4. Port guidance

1. Implement `string_width(s, ea: bool)` and `fill_right(s, w, ea)` in one module, mirroring
   `RW/runewidth.go:593-652`, `557-590` and `922-929`. Never call `.chars().count()` or `.len()` for
   padding (PR #856 fixed exactly that in Go).
2. Compute EA **once at startup** with the exact `handleEnv` + POSIX `IsEastAsian` rules (§2.1). That
   covers `RUNEWIDTH_EASTASIAN=="1"` only, LC_ALL > LC_CTYPE > LANG, C/POSIX, `@cjk_narrow`, and
   CJK + UTF-8 = EA. Pin `RUNEWIDTH_EASTASIAN=0` (or `LANG=C.UTF-8`) in `app record` and
   `app replay` environments so goldens do not depend on the recorder's locale. Add one replay case
   with `RUNEWIDTH_EASTASIAN=1` and a dict with ambiguous characters (Greek/Cyrillic/`°`/`’`).
3. Controls are width 0, including TAB. In `adjustTable`, apply the `\r\n`/`\n`/`\r` -> `<br />`
   replacement **before** measuring, as in md.go:968-983. Row index 1 becomes dashes of width w.
   The header separator (md.go:803) uses the width of the dictionary-translated header.
4. `tbls ls` (tablewriter v0.0.5): strip `\x1b\[(?:[0-9]{1,3}(?:;[0-9]{1,3})*)?[m|K]` first, then
   apply the same width function (`TW/util.go:18-22`). Tabs inside comments are **not** replaced and
   measure 0.
5. `tbls coverage`: `maxWidth = max(width("All tables")=10, width(name)+1)`, padded with fill_right
   (`cmd/coverage.go:78-98`).
6. Keep invalid-UTF-8 behaviour in mind: Go strings from drivers may hold bad bytes (one U+FFFD per
   byte, each Ambiguous). If the Rust side decodes with `from_utf8_lossy`, widths can differ. Add a
   fixture or document the divergence.
7. Add a unit test that ports the comparison table in §3 (both modes) and asserts Go-parity values.
   This guards against a later swap to unicode-width.
