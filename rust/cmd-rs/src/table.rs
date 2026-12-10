//! The olekukonko/tablewriter v0.0.5 layout `tbls ls` uses (`cmd/ls.go`): no borders, no
//! wrapping, no header formatting, `NoWhiteSpace` with `\t` padding, headers aligned left and
//! cells aligned by `ALIGN_DEFAULT` (right for numbers).
//!
//! Widths are tablewriter's `DisplayWidth`: go-runewidth v0.0.31 `StringWidth` (the port in
//! `output-md-rs`, East Asian mode from the environment) after removing ANSI color
//! sequences. A cell holding `\n` spans several lines (`getLines`).

use output_md_rs::runewidth;

/// `decimal` in tablewriter (`table.go:39`); `percent` there can never match.
fn is_decimal(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    if let Some(f) = frac
        && (f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if !int.is_empty() && int.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // \d{1,3}(?:,\d{3})*
    let mut groups = int.split(',');
    let first = groups.next().unwrap_or_default();
    (1..=3).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_digit())
        && groups.all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
}

/// tablewriter's `ansi` regexp, `\033\[(?:[0-9]{1,3}(?:;[0-9]{1,3})*)?[m|K]`, removed with
/// `ReplaceAllLiteralString`. The group can only end before the first byte that is neither a
/// digit nor `;`, so each match is decided there.
fn strip_ansi(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('\x1b') {
        return std::borrow::Cow::Borrowed(s);
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut kept = 0;
    while i < b.len() {
        if b.get(i) == Some(&0x1b) && b.get(i + 1) == Some(&b'[') {
            let start = i + 2;
            let mut j = start;
            while b.get(j).is_some_and(|c| c.is_ascii_digit() || *c == b';') {
                j += 1;
            }
            let params = s.get(start..j).unwrap_or_default();
            let params_ok = params.is_empty()
                || params
                    .split(';')
                    .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit()));
            if params_ok && matches!(b.get(j), Some(b'm' | b'|' | b'K')) {
                out.push_str(s.get(kept..i).unwrap_or_default());
                i = j + 1;
                kept = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(s.get(kept..).unwrap_or_default());
    std::borrow::Cow::Owned(out)
}

/// tablewriter `DisplayWidth`.
fn display_width(s: &str, east_asian: bool) -> usize {
    runewidth::string_width(&strip_ansi(s), east_asian)
}

/// tablewriter `PadRight(s, " ", width)` / `PadLeft`.
fn pad(s: &str, width: usize, left: bool, east_asian: bool) -> String {
    let gap = width.saturating_sub(display_width(s, east_asian));
    let fill = " ".repeat(gap);
    if left {
        format!("{fill}{s}")
    } else {
        format!("{s}{fill}")
    }
}

/// `parseDimension` without wrapping: the cell's lines and its widest line.
fn dimension(s: &str, east_asian: bool) -> (Vec<&str>, usize) {
    let lines: Vec<&str> = s.split('\n').collect();
    let w = lines
        .iter()
        .map(|l| display_width(l, east_asian))
        .max()
        .unwrap_or(0);
    (lines, w)
}

/// Renders `header` (empty for none) and `rows` with go-runewidth's East Asian mode taken
/// from the process environment.
pub fn render(header: &[&str], rows: &[Vec<String>]) -> String {
    render_with(header, rows, runewidth::default_east_asian())
}

/// `SetHeader`, `Append` for each row, then `Render` (`printHeading`, `printRows`).
pub fn render_with(header: &[&str], rows: &[Vec<String>], east_asian: bool) -> String {
    let mut cs: Vec<usize> = Vec::new();
    let mut measure = |i: usize, w: usize| {
        if cs.len() <= i {
            cs.resize(i + 1, 0);
        }
        if let Some(c) = cs.get_mut(i) {
            *c = (*c).max(w);
        }
    };
    let heads: Vec<(Vec<&str>, usize)> = header.iter().map(|h| dimension(h, east_asian)).collect();
    for (i, (_, w)) in heads.iter().enumerate() {
        measure(i, *w);
    }
    let cells: Vec<Vec<(Vec<&str>, usize)>> = rows
        .iter()
        .map(|r| r.iter().map(|c| dimension(c, east_asian)).collect())
        .collect();
    for row in &cells {
        for (i, (_, w)) in row.iter().enumerate() {
            measure(i, *w);
        }
    }
    let width = |y: usize| cs.get(y).copied().unwrap_or(0);
    let mut out = String::new();
    if !heads.is_empty() {
        let height = heads.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
        let end = cs.len().saturating_sub(1);
        for x in 0..height {
            for y in 0..cs.len() {
                let h = heads
                    .get(y)
                    .and_then(|(l, _)| l.get(x))
                    .copied()
                    .unwrap_or("");
                out.push_str(&pad(h, width(y), false, east_asian));
                out.push_str(if y == end { " " } else { "\t" });
            }
            out.push('\n');
        }
    }
    for row in &cells {
        let height = row.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
        for x in 0..height {
            for (y, (lines, _)) in row.iter().enumerate() {
                // Shorter cells are padded with "  " lines.
                let s = lines.get(x).copied().unwrap_or("  ");
                out.push_str(&pad(s, width(y), is_decimal(s.trim()), east_asian));
                out.push('\t');
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals() {
        for s in ["1", "-12", "1,234", "12.5", "1,234.50", "007"] {
            assert!(is_decimal(s), "{s}");
        }
        for s in ["", "-", "1,23", "1.", ".5", "a1", "1,2345", "1234,567"] {
            assert!(!is_decimal(s), "{s}");
        }
    }

    #[test]
    fn layout() {
        let rows = vec![vec!["users".to_string(), "table".into(), String::new()]];
        let got = render_with(&["NAME", "TYPE", "COMMENT"], &rows, false);
        assert_eq!(got, "NAME \tTYPE \tCOMMENT \nusers\ttable\t       \t\n");
        let rows = vec![
            vec!["表".to_string(), "a\nbb".into()],
            vec!["\x1b[31mx\x1b[0m".to_string(), "12".into()],
        ];
        assert_eq!(
            render_with(&[], &rows, false),
            "表\ta \t\n  \tbb\t\n\x1b[31mx\x1b[0m \t12\t\n"
        );
    }

    #[test]
    fn ansi() {
        assert_eq!(
            strip_ansi("a\x1b[1;22mb\x1b[m\x1b[|\x1b[1234m\x1b[1;m"),
            "ab\x1b[1234m\x1b[1;m"
        );
    }
}
