//! Rust port of tbls `coverage/coverage.go` (`Measure` and its result structs) and of the output
//! half of `cmd/coverage.go` (`tbls coverage`: the plain table and `-t json`).
//!
//! The command's front half (`--when`, `config.New`, [`load_args`], `Config.Load`,
//! `getSchemaFromJSONorDSN`, then `Config.ModifySchema` once more) belongs to the caller; this
//! crate starts from the schema those steps produced. Nothing here can fail: Go's only error
//! path after `ModifySchema` is a failed write of the JSON encoder to stdout.

use config_rs::ConfigOption;
use output_md_rs::runewidth;
use schema_rs::Schema;

/// `output/config.NoTableComment`: a table comment that does not count as documented.
pub const NO_TABLE_COMMENT: &str = "table comment required.";
/// `output/config.NoColumnComment`: a column comment that does not count as documented.
pub const NO_COLUMN_COMMENT: &str = "column comment required.";

/// Go `coverage.Coverage`. `covered` and `total` are `json:"-"`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Coverage {
    pub name: String,
    pub coverage: f64,
    /// Go's `Tables` is a nil slice (JSON `null`) when the schema has no table; it is never an
    /// empty non-nil slice, so an empty `Vec` stands for nil.
    pub tables: Vec<TableCoverage>,
    pub covered: usize,
    pub total: usize,
}

/// Go `coverage.TableCoverage`. `covered` and `total` are `json:"-"`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TableCoverage {
    pub name: String,
    pub coverage: f64,
    pub covered: usize,
    pub total: usize,
}

/// Go `coverage.Measure(s)`: one point for the schema description, and per table one for the
/// table comment and one for each column, index, constraint and trigger comment.
pub fn measure(s: &Schema) -> Coverage {
    let mut cover = Coverage {
        name: s.name.clone(),
        ..Coverage::default()
    };
    cover.total += 1;
    if !s.desc.is_empty() {
        cover.covered += 1;
    }
    for &tid in &s.tables {
        let t = s.table(tid);
        let mut tc = TableCoverage {
            name: t.name.clone(),
            ..TableCoverage::default()
        };
        let mut count = |documented: bool| {
            tc.total += 1;
            if documented {
                tc.covered += 1;
            }
        };
        count(!t.comment.is_empty() && t.comment != NO_TABLE_COMMENT);
        for &cid in &t.columns {
            let c = s.column(cid);
            count(!c.comment.is_empty() && c.comment != NO_COLUMN_COMMENT);
        }
        for i in &t.indexes {
            count(!i.comment.is_empty());
        }
        for c in &t.constraints {
            count(!c.comment.is_empty());
        }
        for trig in &t.triggers {
            count(!trig.comment.is_empty());
        }
        tc.coverage = percent(tc.covered, tc.total);
        cover.total += tc.total;
        cover.covered += tc.covered;
        cover.tables.push(tc);
    }
    cover.coverage = percent(cover.covered, cover.total);
    cover
}

/// `round(float64(covered) / float64(total) * 100)`; `total` is at least 1 everywhere Go
/// calls it (the schema and each table count themselves), so the result is never NaN.
#[allow(clippy::cast_precision_loss)]
pub fn percent(covered: usize, total: usize) -> f64 {
    round(covered as f64 / total as f64 * 100.0)
}

/// Go `coverage.round`: `math.Floor(f*shift+.5) / shift` with `shift = math.Pow(10, 1)` (10
/// exactly). Rust never fuses `f*shift+.5` into an FMA; Go does not on amd64 either.
fn round(f: f64) -> f64 {
    let shift = 10.0_f64;
    (f * shift + 0.5).floor() / shift
}

/// Go `loadCoverageArgs(args)` with the `--dsn` flag value: more than one positional argument
/// is the error `too many arguments`; otherwise the positional DSN, then `--dsn` (which wins,
/// being applied last), as `config.DSNURL` options.
pub fn load_args(args: &[String], dsn: &str) -> Result<Vec<ConfigOption>, String> {
    let mut options = Vec::new();
    if args.len() > 1 {
        return Err("too many arguments".to_string());
    }
    if let Some(arg) = args.first() {
        options.push(ConfigOption::DsnUrl(arg.clone()));
    }
    if !dsn.is_empty() {
        options.push(ConfigOption::DsnUrl(dsn.to_string()));
    }
    Ok(options)
}

/// How the process prints: gommon/color colours the header only when stdout is a terminal,
/// and go-runewidth measures East Asian ambiguous runes as wide per the locale environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Style {
    pub color: bool,
    pub east_asian: bool,
}

impl Style {
    /// The style of this process, as Go computes it at start-up: colour iff stdout is a
    /// terminal (`isatty.IsTerminal(os.Stdout.Fd())`), East Asian width from
    /// `RUNEWIDTH_EASTASIAN` / `LC_ALL` / `LC_CTYPE` / `LANG`.
    pub fn from_process() -> Style {
        Style {
            color: std::io::IsTerminal::is_terminal(&std::io::stdout()),
            east_asian: runewidth::default_east_asian(),
        }
    }
}

/// What `tbls coverage` prints on stdout and its exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub code: u8,
}

/// The end of `tbls coverage`'s RunE: `coverage.Measure(s)` and the output for `-t format`.
/// `json` prints the indented JSON; any other value, the empty default included, prints the
/// table (Go does not validate `--format` here). Always exit 0.
pub fn output(s: &Schema, format: &str, style: Style) -> Output {
    let cover = measure(s);
    Output {
        stdout: render(&cover, format, style),
        code: 0,
    }
}

/// The bytes `tbls coverage` writes for a measured coverage.
pub fn render(cover: &Coverage, format: &str, style: Style) -> Vec<u8> {
    match format {
        "json" => to_json(cover).into_bytes(),
        _ => to_table(cover, style).into_bytes(),
    }
}

/// The default output: a header in bold white (terminal only), the overall line, then one
/// line per table indented by one space, names padded to the widest name plus one.
pub fn to_table(cover: &Coverage, style: Style) -> String {
    let ea = style.east_asian;
    let mut max_width = runewidth::string_width("All tables", ea);
    for t in &cover.tables {
        let l = runewidth::string_width(&t.name, ea);
        if l + 1 > max_width {
            max_width = l + 1;
        }
    }
    let white_bold = |msg: &str| {
        if style.color {
            format!("\x1b[37;1m{msg}\x1b[0m")
        } else {
            msg.to_string()
        }
    };
    let mut out = String::new();
    out.push_str(&white_bold(&runewidth::fill_right("Table", max_width, ea)));
    out.push_str("  ");
    out.push_str(&white_bold("Coverage"));
    out.push('\n');
    out.push_str(&runewidth::fill_right("All tables", max_width, ea));
    out.push_str("  ");
    out.push_str(&go_g(cover.coverage));
    out.push_str("%\n");
    for t in &cover.tables {
        out.push(' ');
        out.push_str(&runewidth::fill_right(&t.name, max_width, ea));
        out.push(' ');
        out.push_str(&go_g(t.coverage));
        out.push_str("%\n");
    }
    out
}

/// `json.NewEncoder(os.Stdout)` with `SetIndent("", "  ")` encoding the coverage (HTML
/// escaping on, trailing newline).
pub fn to_json(cover: &Coverage) -> String {
    let mut out = String::from("{\n  \"name\": ");
    out.push_str(&schema_rs::go_json_string(&cover.name));
    out.push_str(",\n  \"coverage\": ");
    out.push_str(&go_json_float(cover.coverage));
    out.push_str(",\n  \"tables\": ");
    if cover.tables.is_empty() {
        out.push_str("null");
    } else {
        out.push_str("[\n");
        for (i, t) in cover.tables.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"name\": ");
            out.push_str(&schema_rs::go_json_string(&t.name));
            out.push_str(",\n      \"coverage\": ");
            out.push_str(&go_json_float(t.coverage));
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }
    out.push_str("\n}\n");
    out
}

/// The shortest round-trip digits of `v` (finite) and its decimal exponent, as
/// `strconv` computes them: `v = 0.d1d2... * 10^(exp+1)`.
fn shortest_digits(v: f64) -> (String, i32) {
    // Rust's `{:e}` is the shortest round-trip representation: "d.ddde-x".
    let s = format!("{:e}", v.abs());
    let (mantissa, exp) = s.split_once('e').unwrap_or((s.as_str(), "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    (digits, exp.parse().unwrap_or(0))
}

/// Go `%e`-style exponent: sign and at least two digits.
fn go_exp(exp: i32) -> String {
    let sign = if exp < 0 { '-' } else { '+' };
    format!("{sign}{:02}", exp.unsigned_abs())
}

/// Go `fmt` `%g` of a float64 (shortest precision: `%e` when the exponent is below -4 or at
/// least 6, plain decimal otherwise).
fn go_g(v: f64) -> String {
    if !v.is_finite() {
        return go_special(v);
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let (digits, exp) = shortest_digits(v);
    if !(-4..6).contains(&exp) {
        return go_e(v.is_sign_negative(), &digits, exp);
    }
    format!("{v}")
}

/// `d.ddde±xx` from shortest digits.
fn go_e(negative: bool, digits: &str, exp: i32) -> String {
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    out.push_str(&digits[..1]);
    if digits.len() > 1 {
        out.push('.');
        out.push_str(&digits[1..]);
    }
    out.push('e');
    out.push_str(&go_exp(exp));
    out
}

fn go_special(v: f64) -> String {
    if v.is_nan() {
        "NaN".to_string()
    } else if v > 0.0 {
        "+Inf".to_string()
    } else {
        "-Inf".to_string()
    }
}

/// `encoding/json`'s float64 encoder: `'f'` format, or `'e'` (exponent without a leading zero
/// for one digit: `1e-07`) when `|v| < 1e-6` or `|v| >= 1e21`. Coverage values are finite.
fn go_json_float(v: f64) -> String {
    let abs = v.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        let (digits, exp) = shortest_digits(v);
        let e = go_e(v.is_sign_negative(), &digits, exp);
        // json cleans "e-07" to "e-7" (n = len; e-0X -> e-X).
        let n = e.len();
        if n >= 4 && &e[n - 4..n - 2] == "e-" && &e[n - 2..n - 1] == "0" {
            return format!("{}{}", &e[..n - 2], &e[n - 1..]);
        }
        return e;
    }
    format!("{v}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_like_go() {
        assert_eq!(go_g(7.4), "7.4");
        assert_eq!(go_g(0.0), "0");
        assert_eq!(go_g(100.0), "100");
        assert_eq!(go_g(33.3), "33.3");
        assert_eq!(go_g(1e6), "1e+06");
        assert_eq!(go_g(123456.0), "123456");
        assert_eq!(go_g(0.0001), "0.0001");
        assert_eq!(go_g(0.00001), "1e-05");
        assert_eq!(go_g(1.5e-7), "1.5e-07");
        assert_eq!(go_json_float(7.4), "7.4");
        assert_eq!(go_json_float(0.0), "0");
        assert_eq!(go_json_float(100.0), "100");
        assert_eq!(go_json_float(1e-7), "1e-7");
        assert_eq!(go_json_float(1e21), "1e+21");
        assert_eq!(go_json_float(1e20), "100000000000000000000");
    }

    #[test]
    fn round_like_go() {
        assert!((round(2.0 / 3.0 * 100.0) - 66.7).abs() < f64::EPSILON);
        assert!((round(1.0 / 8.0 * 100.0) - 12.5).abs() < f64::EPSILON);
        assert!(round(0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn args() {
        assert_eq!(
            load_args(&["a".into(), "b".into()], ""),
            Err("too many arguments".to_string())
        );
        assert_eq!(
            load_args(&["a".into()], "b"),
            Ok(vec![
                ConfigOption::DsnUrl("a".into()),
                ConfigOption::DsnUrl("b".into())
            ])
        );
        assert_eq!(load_args(&[], ""), Ok(vec![]));
    }

    #[test]
    fn empty_schema() {
        let s = Schema::default();
        let c = measure(&s);
        assert_eq!((c.covered, c.total), (0, 1));
        assert_eq!(
            to_json(&c),
            "{\n  \"name\": \"\",\n  \"coverage\": 0,\n  \"tables\": null\n}\n"
        );
        assert_eq!(
            to_table(&c, Style::default()),
            "Table       Coverage\nAll tables  0%\n"
        );
    }
}
