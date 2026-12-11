//! Port of `github.com/mattn/go-runewidth` v0.0.31 `StringWidth` and `FillRight` (the
//! package-level functions tbls calls, which use `DefaultCondition`: `StrictEmojiNeutral`
//! true, `EastAsianWidth` from the environment at process start), with the grapheme
//! cluster segmentation of `github.com/clipperhouse/uax29/v2` v2.2.0 it relies on.
//!
//! The tables in [`tables`] are generated from the Go packages themselves (every scalar
//! value queried through the Go code), so per-rune widths, the joiner set, the glyph
//! starters and the grapheme break properties are exactly Go's.

mod tables;

use std::sync::OnceLock;

/// Go `Condition.RuneWidth(r)` with `StrictEmojiNeutral` true.
pub fn rune_width(r: char, east_asian: bool) -> usize {
    let c = u32::from(r);
    match find3(&tables::WIDTH, c) {
        Some((w, wea)) => usize::from(if east_asian { wea } else { w }),
        None => 1,
    }
}

fn find3(t: &[(u32, u32, u8, u8)], c: u32) -> Option<(u8, u8)> {
    let i = t.partition_point(|&(_, last, _, _)| last < c);
    match t.get(i) {
        Some(&(first, _, w, wea)) if first <= c => Some((w, wea)),
        _ => None,
    }
}

fn in_table(t: &[(u32, u32)], c: u32) -> bool {
    let i = t.partition_point(|&(_, last)| last < c);
    matches!(t.get(i), Some(&(first, _)) if first <= c)
}

/// Go `isJoiner`.
fn is_joiner(r: char) -> bool {
    in_table(&tables::JOINER, u32::from(r))
}

/// Go `r >= 0x1100 && startsGlyph(r)`.
fn starts_glyph(r: char) -> bool {
    in_table(&tables::GLYPH_START, u32::from(r))
}

// uax29 property bits (graphemes/trie.go).
const CR: u16 = 1;
const CONTROL: u16 = 1 << 1;
const EXTEND: u16 = 1 << 2;
const EXTENDED_PICTOGRAPHIC: u16 = 1 << 3;
const L: u16 = 1 << 4;
const LF: u16 = 1 << 5;
const LV: u16 = 1 << 6;
const LVT: u16 = 1 << 7;
const PREPEND: u16 = 1 << 8;
const REGIONAL_INDICATOR: u16 = 1 << 9;
const SPACING_MARK: u16 = 1 << 10;
const T: u16 = 1 << 11;
const V: u16 = 1 << 12;
const ZWJ: u16 = 1 << 13;
const IGNORE: u16 = EXTEND;

/// uax29 `lookup` of one scalar value.
fn gbp(r: char) -> u16 {
    let c = u32::from(r);
    let t = &tables::GBP;
    let i = t.partition_point(|&(_, last, _)| last < c);
    match t.get(i) {
        Some(&(first, _, p)) if first <= c => p,
        _ => 0,
    }
}

/// uax29 v2.2.0 `splitFunc` with `atEOF` true on valid UTF-8: the byte length of the
/// first grapheme cluster of a non-empty `data`.
fn first_cluster_len(data: &str) -> usize {
    let mut it = data.char_indices();
    let Some((_, first)) = it.next() else {
        return 0;
    };
    let mut current = gbp(first);
    let mut pos = first.len_utf8();
    let mut last_ex_ignore: u16 = 0;
    let mut last_last_ex_ignore: u16 = 0;
    let mut ri_count = 0usize;
    for (i, r) in it {
        debug_assert_eq!(i, pos);
        let last = current;
        if last & IGNORE == 0 {
            last_last_ex_ignore = last_ex_ignore;
            last_ex_ignore = last;
        }
        current = gbp(r);
        let w = r.len_utf8();
        if current | last == 0 {
            break;
        }
        // GB3
        if current & LF != 0 && last & CR != 0 {
            pos += w;
            continue;
        }
        // GB4, GB5
        if (current | last) & (CONTROL | CR | LF) != 0 {
            break;
        }
        // GB6
        if current & (L | V | LV | LVT) != 0 && last & L != 0 {
            pos += w;
            continue;
        }
        // GB7
        if current & (V | T) != 0 && last & (LV | V) != 0 {
            pos += w;
            continue;
        }
        // GB8
        if current & T != 0 && last & (LVT | T) != 0 {
            pos += w;
            continue;
        }
        // GB9
        if current & (EXTEND | ZWJ) != 0 {
            pos += w;
            continue;
        }
        // GB9a
        if current & SPACING_MARK != 0 {
            pos += w;
            continue;
        }
        // GB9b
        if last & PREPEND != 0 {
            pos += w;
            continue;
        }
        // GB11
        if current & EXTENDED_PICTOGRAPHIC != 0
            && last & ZWJ != 0
            && last_last_ex_ignore & EXTENDED_PICTOGRAPHIC != 0
        {
            pos += w;
            continue;
        }
        // GB12, GB13
        if (current & last) & REGIONAL_INDICATOR != 0 {
            ri_count += 1;
            if ri_count % 2 == 1 {
                pos += w;
                continue;
            }
        }
        break;
    }
    pos
}

/// Go `graphemeWidth`.
fn grapheme_width(cluster: &str, east_asian: bool) -> usize {
    let mut chars = cluster.chars();
    if let (Some(r), None) = (chars.next(), chars.next()) {
        return rune_width(r, east_asian);
    }
    let mut width = 0usize;
    let mut glyph: Option<usize> = None;
    for r in cluster.chars() {
        let w = rune_width(r, east_asian);
        if glyph.is_none() && starts_glyph(r) {
            glyph = Some(0);
        }
        match glyph.as_mut() {
            Some(g) => *g += w,
            None => width += w,
        }
    }
    width + glyph.unwrap_or(0).min(2)
}

/// Go `Condition.StringWidth(s)`. Text that is not UTF-8 (escapes inside a
/// `schema_rs::gostr::Scope`) is measured as Go decodes it: each invalid byte is one
/// `utf8.RuneError` (U+FFFD).
pub fn string_width(s: &str, east_asian: bool) -> usize {
    let lossy = schema_rs::gostr::go_lossy(s);
    let s: &str = &lossy;
    if s.is_ascii() {
        return s.bytes().filter(|&b| (0x20..0x7f).contains(&b)).count();
    }
    // Go: a string that is a single rune is measured with RuneWidth; otherwise the plain sum
    // when no rune can join a cluster, else the sum of the grapheme cluster widths.
    if !s.chars().any(is_joiner) {
        return s.chars().map(|r| rune_width(r, east_asian)).sum();
    }
    let mut width = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let n = first_cluster_len(rest);
        width += grapheme_width(&rest[..n], east_asian);
        rest = &rest[n..];
    }
    width
}

/// Go `Condition.FillRight(s, w)`.
pub fn fill_right(s: &str, w: usize, east_asian: bool) -> String {
    let width = string_width(s, east_asian);
    if w > width {
        let mut out = String::with_capacity(s.len() + w - width);
        out.push_str(s);
        out.extend(std::iter::repeat_n(' ', w - width));
        out
    } else {
        s.to_string()
    }
}

/// Go `strings.ToLower` for the locale names `isEastAsian` compares (only an ASCII result
/// can match a charset name; `İ` lowers to `i` in Go, not to `i̇`).
fn go_lower(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\u{130}' {
                return 'i';
            }
            let mut l = c.to_lowercase();
            match (l.next(), l.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        })
        .collect()
}

fn mblen(charset: &str) -> usize {
    match charset {
        "utf-8" | "utf8" => 6,
        "jis" => 8,
        "euctw" | "gb18030" => 4,
        "eucjp" => 3,
        "euckr" | "euccn" | "sjis" | "shiftjis" | "cp932" | "cp51932" | "cp936" | "cp949"
        | "cp950" | "big5" | "big5hkscs" | "gbk" | "gb2312" => 2,
        _ => 1,
    }
}

fn lang_len(locale: &str) -> usize {
    locale.bytes().take_while(u8::is_ascii_lowercase).count()
}

/// Go `localeCharset`.
fn locale_charset(locale: &str) -> &str {
    let n = lang_len(locale);
    if !(2..=3).contains(&n) {
        return "";
    }
    let mut rest = &locale[n..];
    let b = rest.as_bytes();
    if b.len() >= 3 && b[0] == b'_' && b[1].is_ascii_uppercase() && b[2].is_ascii_uppercase() {
        rest = &rest[3..];
    }
    if rest.len() >= 2 && rest.as_bytes()[0] == b'.' {
        return &rest[1..];
    }
    ""
}

/// Go `isEastAsian(locale)` (runewidth_posix.go).
pub fn is_east_asian_locale(locale: &str) -> bool {
    let cs = locale_charset(locale);
    let mut charset = if cs.is_empty() {
        go_lower(locale)
    } else {
        go_lower(cs)
    };
    if charset.ends_with("@cjk_narrow") {
        return false;
    }
    if let Some(p) = charset.find('@') {
        charset.truncate(p);
    }
    let cjk = matches!(&locale[..lang_len(locale)], "ja" | "ko" | "zh");
    if cs.is_empty() && cjk {
        return true;
    }
    let normalized: String = charset.chars().filter(|&c| c != '-' && c != '_').collect();
    mblen(&normalized) > 1 && (!charset.starts_with('u') || cjk)
}

/// Go `handleEnv` + POSIX `IsEastAsian`, with an explicit environment.
pub fn east_asian_from(getenv: impl Fn(&str) -> Option<String>) -> bool {
    let get = |k: &str| getenv(k).unwrap_or_default();
    let env = get("RUNEWIDTH_EASTASIAN");
    if !env.is_empty() {
        return env == "1";
    }
    let mut locale = get("LC_ALL");
    if locale.is_empty() {
        locale = get("LC_CTYPE");
    }
    if locale.is_empty() {
        locale = get("LANG");
    }
    if locale == "POSIX" || locale == "C" {
        return false;
    }
    let b = locale.as_bytes();
    if b.len() > 1 && b[0] == b'C' && (b[1] == b'.' || b[1] == b'-') {
        return false;
    }
    is_east_asian_locale(&locale)
}

/// Go's `runewidth.DefaultCondition.EastAsianWidth`, computed once from the process
/// environment like the package's `init`.
pub fn default_east_asian() -> bool {
    static EA: OnceLock<bool> = OnceLock::new();
    *EA.get_or_init(|| {
        east_asian_from(|k| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths() {
        assert_eq!(string_width("ユーザー", false), 8);
        assert_eq!(string_width("A\tB", false), 2);
        assert_eq!(string_width("\r\n", false), 0);
        assert_eq!(string_width("❤️", false), 1);
        assert_eq!(string_width("A\u{1F3FD}", false), 3);
        assert_eq!(string_width("\u{1100}\u{1100}\u{1161}", false), 2);
        assert_eq!(string_width("α", true), 2);
        assert_eq!(string_width("α", false), 1);
        assert_eq!(fill_right("説明", 6, false), "説明  ");
    }

    #[test]
    fn locales() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(kk, _)| *kk == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert!(east_asian_from(env(&[("LANG", "ja_JP.UTF-8")])));
        assert!(east_asian_from(env(&[("LANG", "ja_JP")])));
        assert!(east_asian_from(env(&[("LANG", "zh_CN.GBK")])));
        assert!(east_asian_from(env(&[("LANG", "ko_KR.EUC-KR")])));
        assert!(east_asian_from(env(&[
            ("LC_CTYPE", "ja_JP.UTF-8"),
            ("LANG", "en_US.UTF-8")
        ])));
        assert!(east_asian_from(env(&[
            ("RUNEWIDTH_EASTASIAN", "1"),
            ("LANG", "C")
        ])));
        assert!(!east_asian_from(env(&[
            ("LC_ALL", "C"),
            ("LANG", "ja_JP.UTF-8")
        ])));
        assert!(!east_asian_from(env(&[("LANG", "ja_JP.UTF-8@cjk_narrow")])));
        assert!(!east_asian_from(env(&[("LANG", "C.UTF-8")])));
        assert!(!east_asian_from(env(&[("LANG", "en_US.UTF-8")])));
        assert!(!east_asian_from(env(&[
            ("RUNEWIDTH_EASTASIAN", "true"),
            ("LANG", "ja_JP.UTF-8")
        ])));
        assert!(!east_asian_from(env(&[])));
    }
}
