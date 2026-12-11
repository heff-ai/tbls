//! Port of `github.com/gertd/go-pluralize` v0.2.1 (`Plural` and `Singular`).
//!
//! Go's regexps are translated for the `regex` crate: `\b` is ASCII in Go, so it is
//! written `(?-u:\b)`; `\w` likewise becomes `[0-9A-Za-z_]` (case folding under `(?i)`
//! applies to both the same way).
//!
//! Not reproduced (`Unsupported`): words whose Go `strings.ToLower`/`ToUpper` would map a
//! character to more than one character in Rust (Go uses simple case mapping), paths
//! where Go would slice inside a multi-byte character, and paths where Go would panic.

use crate::error::Result;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

struct Rule {
    expression: Regex,
    replacement: &'static str,
}

struct Client {
    plural_rules: Vec<Rule>,
    singular_rules: Vec<Rule>,
    uncountables: HashSet<String>,
    irregular_singles: HashMap<String, String>,
    irregular_plurals: HashMap<String, String>,
}

const IRREGULAR_RULES: &[(&str, &str)] = &[
    ("I", "we"),
    ("me", "us"),
    ("he", "they"),
    ("she", "they"),
    ("them", "them"),
    ("myself", "ourselves"),
    ("yourself", "yourselves"),
    ("itself", "themselves"),
    ("herself", "themselves"),
    ("himself", "themselves"),
    ("themself", "themselves"),
    ("is", "are"),
    ("was", "were"),
    ("has", "have"),
    ("this", "these"),
    ("that", "those"),
    ("my", "our"),
    ("its", "their"),
    ("his", "their"),
    ("her", "their"),
    ("echo", "echoes"),
    ("dingo", "dingoes"),
    ("volcano", "volcanoes"),
    ("tornado", "tornadoes"),
    ("torpedo", "torpedoes"),
    ("genus", "genera"),
    ("viscus", "viscera"),
    ("stigma", "stigmata"),
    ("stoma", "stomata"),
    ("dogma", "dogmata"),
    ("lemma", "lemmata"),
    ("schema", "schemata"),
    ("anathema", "anathemata"),
    ("ox", "oxen"),
    ("axe", "axes"),
    ("die", "dice"),
    ("yes", "yeses"),
    ("foot", "feet"),
    ("eave", "eaves"),
    ("goose", "geese"),
    ("tooth", "teeth"),
    ("quiz", "quizzes"),
    ("human", "humans"),
    ("proof", "proofs"),
    ("carve", "carves"),
    ("valve", "valves"),
    ("looey", "looies"),
    ("thief", "thieves"),
    ("groove", "grooves"),
    ("pickaxe", "pickaxes"),
    ("passerby", "passersby"),
    ("canvas", "canvases"),
    ("sms", "sms"),
];

const PLURALIZATION_RULES: &[(&str, &str)] = &[
    (r"(?i)s?$", "s"),
    (r"(?i)[^[:ascii:]]$", "$0"),
    (r"(?i)([^aeiou]ese)$", "$1"),
    (r"(?i)(ax|test)is$", "$1es"),
    (r"(?i)(alias|[^aou]us|t[lm]as|gas|ris)$", "$1es"),
    (r"(?i)(e[mn]u)s?$", "$1s"),
    (r"(?i)([^l]ias|[aeiou]las|[ejzr]as|[iu]am)$", "$1"),
    (
        r"(?i)(alumn|syllab|vir|radi|nucle|fung|cact|stimul|termin|bacill|foc|uter|loc|strat)(?:us|i)$",
        "$1i",
    ),
    (r"(?i)(alumn|alg|vertebr)(?:a|ae)$", "$1ae"),
    (r"(?i)(seraph|cherub)(?:im)?$", "$1im"),
    (r"(?i)(her|at|gr)o$", "$1oes"),
    (
        r"(?i)(agend|addend|millenni|dat|extrem|bacteri|desiderat|strat|candelabr|errat|ov|symposi|curricul|automat|quor)(?:a|um)$",
        "$1a",
    ),
    (
        r"(?i)(apheli|hyperbat|periheli|asyndet|noumen|phenomen|criteri|organ|prolegomen|hedr|automat)(?:a|on)$",
        "$1a",
    ),
    (r"(?i)sis$", "ses"),
    (r"(?i)(?:(kni|wi|li)fe|(ar|l|ea|eo|oa|hoo)f)$", "$1$2ves"),
    (r"(?i)([^aeiouy]|qu)y$", "$1ies"),
    (r"(?i)([^ch][ieo][ln])ey$", "$1ies"),
    (r"(?i)(x|ch|ss|sh|zz)$", "$1es"),
    (
        r"(?i)(matr|cod|mur|sil|vert|ind|append)(?:ix|ex)$",
        "$1ices",
    ),
    (r"(?i)(?-u:\b)((?:tit)?m|l)(?:ice|ouse)$", "$1ice"),
    (r"(?i)(pe)(?:rson|ople)$", "$1ople"),
    (r"(?i)(child)(?:ren)?$", "$1ren"),
    (r"(?i)eaux$", "$0"),
    (r"(?i)m[ae]n$", "men"),
    ("thou", "you"),
];

const SINGULARIZATION_RULES: &[(&str, &str)] = &[
    (r"(?i)s$", ""),
    (r"(?i)(ss)$", "$1"),
    (
        r"(?i)(wi|kni|(?:after|half|high|low|mid|non|night|[^0-9A-Za-z_]|^)li)ves$",
        "$1fe",
    ),
    (r"(?i)(ar|(?:wo|[ae])l|[eo][ao])ves$", "$1f"),
    (r"(?i)ies$", "y"),
    (
        r"(?i)(dg|ss|ois|lk|ok|wn|mb|th|ch|ec|oal|is|ck|ix|sser|ts|wb)ies$",
        "$1ie",
    ),
    (
        r"(?i)(?-u:\b)(l|(?:neck|cross|hog|aun)?t|coll|faer|food|gen|goon|group|hipp|junk|vegg|(?:pork)?p|charl|calor|cut)ies$",
        "$1ie",
    ),
    (r"(?i)(?-u:\b)(mon|smil)ies$", "$1ey"),
    (r"(?i)(?-u:\b)((?:tit)?m|l)ice$", "$1ouse"),
    (r"(?i)(seraph|cherub)im$", "$1"),
    (
        r"(?i)(x|ch|ss|sh|zz|tto|go|cho|alias|[^aou]us|t[lm]as|gas|(?:her|at|gr)o|[aeiou]ris)(?:es)?$",
        "$1",
    ),
    (
        r"(?i)(analy|diagno|parenthe|progno|synop|the|empha|cri|ne)(?:sis|ses)$",
        "$1sis",
    ),
    (r"(?i)(movie|twelve|abuse|e[mn]u)s$", "$1"),
    (r"(?i)(test)(?:is|es)$", "$1is"),
    (
        r"(?i)(alumn|syllab|vir|radi|nucle|fung|cact|stimul|termin|bacill|foc|uter|loc|strat)(?:us|i)$",
        "$1us",
    ),
    (
        r"(?i)(agend|addend|millenni|dat|extrem|bacteri|desiderat|strat|candelabr|errat|ov|symposi|curricul|quor)a$",
        "$1um",
    ),
    (
        r"(?i)(apheli|hyperbat|periheli|asyndet|noumen|phenomen|criteri|organ|prolegomen|hedr|automat)a$",
        "$1on",
    ),
    (r"(?i)(alumn|alg|vertebr)ae$", "$1a"),
    (r"(?i)(cod|mur|sil|vert|ind)ices$", "$1ex"),
    (r"(?i)(matr|append)ices$", "$1ix"),
    (r"(?i)(pe)(rson|ople)$", "$1rson"),
    (r"(?i)(child)ren$", "$1"),
    (r"(?i)(eau)x?$", "$1"),
    (r"(?i)men$", "man"),
];

const UNCOUNTABLE_RULES: &[&str] = &[
    "adulthood",
    "advice",
    "agenda",
    "aid",
    "aircraft",
    "alcohol",
    "ammo",
    "analytics",
    "anime",
    "athletics",
    "audio",
    "bison",
    "blood",
    "bream",
    "buffalo",
    "butter",
    "carp",
    "cash",
    "chassis",
    "chess",
    "clothing",
    "cod",
    "commerce",
    "cooperation",
    "corps",
    "debris",
    "diabetes",
    "digestion",
    "elk",
    "energy",
    "equipment",
    "excretion",
    "expertise",
    "firmware",
    "flounder",
    "fun",
    "gallows",
    "garbage",
    "graffiti",
    "hardware",
    "headquarters",
    "health",
    "herpes",
    "highjinks",
    "homework",
    "housework",
    "information",
    "jeans",
    "justice",
    "kudos",
    "labour",
    "literature",
    "machinery",
    "mackerel",
    "mail",
    "media",
    "mews",
    "moose",
    "music",
    "mud",
    "manga",
    "news",
    "only",
    "personnel",
    "pike",
    "plankton",
    "pliers",
    "police",
    "pollution",
    "premises",
    "rain",
    "research",
    "rice",
    "salmon",
    "scissors",
    "series",
    "sewage",
    "shambles",
    "shrimp",
    "software",
    "staff",
    "swine",
    "tennis",
    "traffic",
    "transportation",
    "trout",
    "tuna",
    "wealth",
    "welfare",
    "whiting",
    "wildebeest",
    "wildlife",
    "you",
    // Regexes.
    r"(?i)pok[eé]mon$",
    r"(?i)[^aeiou]ese$",
    r"(?i)deer$",
    r"(?i)(fish)$",
    r"(?i)measles$",
    r"(?i)o[iu]s$",
    r"(?i)pox$",
    r"(?i)sheep$",
];

fn is_expr(s: &str) -> bool {
    s.starts_with('(')
}

/// Go `sanitizeRule`.
fn sanitize_rule(rule: &str) -> Option<Regex> {
    if is_expr(rule) {
        Regex::new(rule).ok()
    } else {
        Regex::new(&format!("(?i)^{rule}$")).ok()
    }
}

static CLIENT: LazyLock<Option<Client>> = LazyLock::new(new_client);

fn new_client() -> Option<Client> {
    let mut c = Client {
        plural_rules: Vec::new(),
        singular_rules: Vec::new(),
        uncountables: HashSet::new(),
        irregular_singles: HashMap::new(),
        irregular_plurals: HashMap::new(),
    };
    for (s, p) in IRREGULAR_RULES {
        let (s, p) = (s.to_ascii_lowercase(), p.to_ascii_lowercase());
        c.irregular_singles.insert(s.clone(), p.clone());
        c.irregular_plurals.insert(p, s);
    }
    for (r, rep) in PLURALIZATION_RULES {
        c.plural_rules.push(Rule {
            expression: sanitize_rule(r)?,
            replacement: rep,
        });
    }
    for (r, rep) in SINGULARIZATION_RULES {
        c.singular_rules.push(Rule {
            expression: sanitize_rule(r)?,
            replacement: rep,
        });
    }
    for w in UNCOUNTABLE_RULES {
        if !is_expr(w) {
            c.uncountables.insert(w.to_ascii_lowercase());
            continue;
        }
        c.plural_rules.push(Rule {
            expression: sanitize_rule(w)?,
            replacement: "$0",
        });
        c.singular_rules.push(Rule {
            expression: sanitize_rule(w)?,
            replacement: "$0",
        });
    }
    Some(c)
}

fn client() -> Result<&'static Client> {
    let Some(c) = CLIENT.as_ref() else {
        unreachable!("go-pluralize's rules are constant regexes that compile (unit tests)");
    };
    Ok(c)
}

/// `unicode.ToLower`: Rust's single-rune mapping (Go's simple mapping), except U+0130
/// (Rust: `i` + U+0307, Go: `i`). Checked rune by rune against Go 1.27 for every scalar
/// value (the same table as `azidentity::gostr`).
fn to_lower_rune(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut l = c.to_lowercase();
    match (l.next(), l.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

/// `unicode.ToUpper`: Rust's mapping where it is a single rune, else Go's simple mapping
/// (the Greek with ypogegrammeni / prosgegrammeni map to their title-case forms; every other
/// rune whose full upper case is several runes, such as ß or the ligatures, is unchanged).
fn to_upper_rune(c: char) -> char {
    let mut u = c.to_uppercase();
    if let (Some(x), None) = (u.next(), u.next()) {
        return x;
    }
    let v = c as u32;
    let mapped = match v {
        0x1F80..=0x1F87 | 0x1F90..=0x1F97 | 0x1FA0..=0x1FA7 => v + 8,
        0x1FB3 => 0x1FBC,
        0x1FC3 => 0x1FCC,
        0x1FF3 => 0x1FFC,
        _ => v,
    };
    char::from_u32(mapped).unwrap_or(c)
}

/// Go `strings.Map(mapping, s)` over Go's bytes `s`: each byte that is not UTF-8 is
/// `utf8.RuneError`, written as U+FFFD (the result is always UTF-8).
fn go_map(s: &[u8], f: fn(char) -> char) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(rest) = s.get(i..).filter(|r| !r.is_empty()) {
        let (c, w) = crate::argbytes::decode_rune(rest);
        out.push(c.map_or('\u{FFFD}', f));
        i += w;
    }
    out
}

/// Go `strings.ToLower` of Go's bytes (simple case mapping per rune; ASCII fast path).
fn go_to_lower_bytes(s: &[u8]) -> String {
    if s.is_ascii() {
        return String::from_utf8_lossy(s).to_ascii_lowercase();
    }
    go_map(s, to_lower_rune)
}

/// Go `strings.ToUpper` of Go's bytes.
fn go_to_upper_bytes(s: &[u8]) -> String {
    if s.is_ascii() {
        return String::from_utf8_lossy(s).to_ascii_uppercase();
    }
    go_map(s, to_upper_rune)
}

/// Go `strings.ToLower` (simple case mapping per character).
pub(crate) fn go_to_lower(s: &str) -> Result<String> {
    Ok(go_to_lower_bytes(s.as_bytes()))
}

/// Go `strings.ToUpper` (simple case mapping per character).
pub(crate) fn go_to_upper(s: &str) -> Result<String> {
    Ok(go_to_upper_bytes(s.as_bytes()))
}

/// Go `restoreCase(word, token)` on Go's bytes of `word` (go-pluralize may pass it a single
/// byte cut out of a multi-byte character, `word[index-1:index]`).
fn restore_case(word: &[u8], token: &str) -> Result<String> {
    if word == token.as_bytes() {
        return Ok(token.to_string());
    }
    if word == go_to_lower_bytes(word).as_bytes() {
        return go_to_lower(token);
    }
    if word == go_to_upper_bytes(word).as_bytes() {
        return go_to_upper(token);
    }
    // `word[:1] == strings.ToUpper(word[:1])`: a first byte that is not UTF-8 alone maps to
    // U+FFFD, so only an ASCII byte that is not a lower-case letter matches.
    let b0 = word.first().copied().unwrap_or(0);
    if b0 < 0x80 && !b0.is_ascii_lowercase() {
        let Some(&t0) = token.as_bytes().first() else {
            // `token[:1]` of "": Go panics (ADR-024). No built-in rule yields an empty
            // replacement for a title-cased match (266,147 words probed), so this is a guard.
            return Err(crate::Error::Unsupported(godiag::crash::slice_bounds(
                "[:1] with length 0",
            )));
        };
        // `strings.ToUpper(token[:1]) + strings.ToLower(token[1:])` on bytes: a cut through
        // a multi-byte character leaves bytes that are not UTF-8, each read as U+FFFD.
        let mut s = go_to_upper_bytes(&[t0]);
        s.push_str(&go_to_lower_bytes(
            token.as_bytes().get(1..).unwrap_or_default(),
        ));
        return Ok(s);
    }
    go_to_lower(token)
}

/// Go `interpolate`: `$N` (one or two digits) replaced by the N-th submatch.
fn interpolate(s: &str, args: &[String]) -> Result<String> {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < b.len() && j < i + 3 && b[j].is_ascii_digit() {
                j += 1;
            }
            let n: usize = s[i + 1..j].parse().unwrap_or(usize::MAX);
            let Some(a) = args.get(n) else {
                // `args[element]` past the submatches: Go panics (ADR-024). The built-in
                // rules only name groups they have, so this is a guard.
                return Err(crate::Error::Unsupported(
                    godiag::crash::index_out_of_range(n, args.len()),
                ));
            };
            out.push_str(a);
            i = j;
            continue;
        }
        let ch_len = s[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    Ok(out)
}

/// Go `replace`: every match is replaced by the replacement computed from the first one.
fn replace(word: &str, rule: &Rule) -> Result<String> {
    let Some(caps) = rule.expression.captures(word) else {
        return Ok(word.to_string());
    };
    let Some(m0) = caps.get(0) else {
        return Ok(word.to_string());
    };
    let args: Vec<String> = (0..caps.len())
        .map(|i| {
            caps.get(i)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default()
        })
        .collect();
    let result = interpolate(rule.replacement, &args)?;
    let repl = if m0.as_str().is_empty() {
        let index = m0.start();
        if index == 0 {
            // `word[index-1:index]` with index 0: Go panics (ADR-024).
            return Err(crate::Error::Unsupported(godiag::crash::slice_bounds(
                "[-1:]",
            )));
        }
        // One byte, possibly cut out of a multi-byte character (Go slices bytes).
        let b = word.as_bytes().get(index - 1).copied().unwrap_or(0);
        restore_case(&[b], &result)?
    } else {
        restore_case(m0.as_str().as_bytes(), &result)?
    };
    Ok(rule
        .expression
        .replace_all(word, regex::NoExpand(&repl))
        .into_owned())
}

fn sanitize_word(c: &Client, token: &str, word: &str, rules: &[Rule]) -> Result<String> {
    if token.is_empty() {
        return Ok(word.to_string());
    }
    if c.uncountables.contains(token) {
        return Ok(word.to_string());
    }
    for rule in rules.iter().rev() {
        if rule.expression.is_match(word) {
            return replace(word, rule);
        }
    }
    Ok(word.to_string())
}

fn replace_word(
    c: &Client,
    replace_map: &HashMap<String, String>,
    keep_map: &HashMap<String, String>,
    rules: &[Rule],
    word: &str,
) -> Result<String> {
    let token = go_to_lower(word)?;
    if keep_map.contains_key(&token) {
        return restore_case(word.as_bytes(), &token);
    }
    if let Some(r) = replace_map.get(&token) {
        return restore_case(word.as_bytes(), r);
    }
    sanitize_word(c, &token, word, rules)
}

/// Go `Client.Plural`.
pub fn plural(word: &str) -> Result<String> {
    let c = client()?;
    replace_word(
        c,
        &c.irregular_singles,
        &c.irregular_plurals,
        &c.plural_rules,
        word,
    )
}

/// Go `Client.Singular`.
pub fn singular(word: &str) -> Result<String> {
    let c = client()?;
    replace_word(
        c,
        &c.irregular_plurals,
        &c.irregular_singles,
        &c.singular_rules,
        word,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        let cases = [
            ("user", "users"),
            ("category", "categories"),
            ("Person", "People"),
            ("box", "boxes"),
            ("status", "statuses"),
            ("fish", "fish"),
            ("", ""),
            ("knife", "knives"),
            ("CAT", "CATS"),
        ];
        for (s, p) in cases {
            assert_eq!(plural(s).unwrap(), p, "{s}");
        }
        let cases = [
            ("users", "user"),
            ("categories", "category"),
            ("people", "person"),
            ("boxes", "box"),
            ("monies", "money"),
            ("posts", "post"),
        ];
        for (p, s) in cases {
            assert_eq!(singular(p).unwrap(), s, "{p}");
        }
    }
}
