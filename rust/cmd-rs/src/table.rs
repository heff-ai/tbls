//! The olekukonko/tablewriter v0.0.5 layout `tbls ls` uses (`cmd/ls.go`): no borders, no
//! wrapping, no header formatting, `NoWhiteSpace` with `\t` padding, headers aligned left and
//! cells aligned by `ALIGN_DEFAULT` (right for numbers).
//!
//! Widths come from go-runewidth; only printable ASCII is measured here (one column per byte),
//! and any other character declines.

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

fn pad_right(s: &str, width: usize) -> String {
    format!("{s}{}", " ".repeat(width.saturating_sub(s.len())))
}

fn pad_left(s: &str, width: usize) -> String {
    format!("{}{s}", " ".repeat(width.saturating_sub(s.len())))
}

/// Renders `header` (empty for none) and `rows`. `None`: a cell holds a character whose width
/// is not measured here.
pub fn render(header: &[&str], rows: &[Vec<String>]) -> Option<String> {
    let measurable = |s: &str| s.bytes().all(|b| (0x20..0x7f).contains(&b));
    if !header.iter().all(|h| measurable(h)) || !rows.iter().flatten().all(|c| measurable(c)) {
        return None;
    }
    let ncols = header
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0));
    let mut cs = vec![0usize; ncols];
    for (i, h) in header.iter().enumerate() {
        cs[i] = cs[i].max(h.len());
    }
    for row in rows {
        for (i, c) in row.iter().enumerate() {
            cs[i] = cs[i].max(c.len());
        }
    }
    let mut out = String::new();
    if !header.is_empty() {
        let end = cs.len() - 1;
        for (y, w) in cs.iter().enumerate() {
            let h = header.get(y).copied().unwrap_or("");
            out.push_str(&pad_right(h, *w));
            out.push_str(if y == end { " " } else { "\t" });
        }
        out.push('\n');
    }
    for row in rows {
        for (y, c) in row.iter().enumerate() {
            if is_decimal(c.trim_matches(' ')) {
                out.push_str(&pad_left(c, cs[y]));
            } else {
                out.push_str(&pad_right(c, cs[y]));
            }
            out.push('\t');
        }
        out.push('\n');
    }
    Some(out)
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
        let got = render(&["NAME", "TYPE", "COMMENT"], &rows).unwrap();
        assert_eq!(got, "NAME \tTYPE \tCOMMENT \nusers\ttable\t       \t\n");
        assert!(render(&[], &[vec!["é".into()]]).is_none());
    }
}
