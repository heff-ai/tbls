//! The two Porter stemmers of the go-sqlite3 build, ported line for line because they differ
//! from each other (and from the textbook algorithm) at the edges: fts3/fts4 `porter`
//! (fts3_porter.c `porter_stemmer` with its `copy_stemmer` fallback; the word is stemmed
//! reversed) and fts5 `porter` (fts5_tokenize.c `fts5PorterCb` and its generated
//! `fts5PorterStep*` rules).

fn at(z: &[u8], i: usize) -> u8 {
    z.get(i).copied().unwrap_or(0)
}

// ---------------------------------------------------------------------------------------
// fts3_porter.c
// ---------------------------------------------------------------------------------------

/// `porterIdChar` / `isDelim`: ASCII bytes that end a token (non-ASCII bytes never do).
pub(super) fn fts3_porter_delim(c: u8) -> bool {
    c & 0x80 == 0 && !(c.is_ascii_alphanumeric() || c == b'_')
}

/// `cType`: 0 vowel, 1 consonant, 2 `y`.
fn ctype(x: u8) -> u8 {
    match x {
        b'a' | b'e' | b'i' | b'o' | b'u' => 0,
        b'y' => 2,
        _ => 1,
    }
}

/// The reversed word being stemmed: `zReverse` and the cursor `z` into it.
struct Rev {
    buf: [u8; 28],
    z: usize,
}

impl Rev {
    fn c(&self, k: usize) -> u8 {
        at(&self.buf, self.z + k)
    }
}

fn is_consonant(b: &[u8], z: usize) -> bool {
    let x = at(b, z);
    if x == 0 {
        return false;
    }
    match ctype(x) {
        0 => false,
        1 => true,
        _ => at(b, z + 1) == 0 || is_vowel(b, z + 1),
    }
}

fn is_vowel(b: &[u8], z: usize) -> bool {
    let x = at(b, z);
    if x == 0 {
        return false;
    }
    match ctype(x) {
        0 => true,
        1 => false,
        _ => is_consonant(b, z + 1),
    }
}

fn skip_vowels(b: &[u8], mut z: usize) -> usize {
    while is_vowel(b, z) {
        z += 1;
    }
    z
}

fn skip_consonants(b: &[u8], mut z: usize) -> usize {
    while is_consonant(b, z) {
        z += 1;
    }
    z
}

fn m_gt_0(b: &[u8], z: usize) -> bool {
    let z = skip_vowels(b, z);
    if at(b, z) == 0 {
        return false;
    }
    let z = skip_consonants(b, z);
    at(b, z) != 0
}

fn m_eq_1(b: &[u8], z: usize) -> bool {
    let z = skip_vowels(b, z);
    if at(b, z) == 0 {
        return false;
    }
    let z = skip_consonants(b, z);
    if at(b, z) == 0 {
        return false;
    }
    let z = skip_vowels(b, z);
    if at(b, z) == 0 {
        return true;
    }
    let z = skip_consonants(b, z);
    at(b, z) == 0
}

fn m_gt_1(b: &[u8], z: usize) -> bool {
    let z = skip_vowels(b, z);
    if at(b, z) == 0 {
        return false;
    }
    let z = skip_consonants(b, z);
    if at(b, z) == 0 {
        return false;
    }
    let z = skip_vowels(b, z);
    if at(b, z) == 0 {
        return false;
    }
    let z = skip_consonants(b, z);
    at(b, z) != 0
}

fn has_vowel(b: &[u8], z: usize) -> bool {
    let z = skip_consonants(b, z);
    at(b, z) != 0
}

fn double_consonant(b: &[u8], z: usize) -> bool {
    is_consonant(b, z) && at(b, z) == at(b, z + 1)
}

fn star_oh(b: &[u8], z: usize) -> bool {
    is_consonant(b, z)
        && !matches!(at(b, z), b'w' | b'x' | b'y')
        && is_vowel(b, z + 1)
        && is_consonant(b, z + 2)
}

type Cond = fn(&[u8], usize) -> bool;

/// `stem`: if the (reversed) word starts with `from` (reversed), replace that ending by `to`
/// (not reversed) when `cond` holds for the rest; true when the ending matched.
fn stem(w: &mut Rev, from: &[u8], to: &[u8], cond: Option<Cond>) -> bool {
    let mut z = w.z;
    for &f in from {
        if at(&w.buf, z) != f {
            return false;
        }
        z += 1;
    }
    if let Some(c) = cond
        && !c(&w.buf, z)
    {
        return true;
    }
    for &t in to {
        z -= 1;
        if let Some(s) = w.buf.get_mut(z) {
            *s = t;
        }
    }
    w.z = z;
    true
}

/// `copy_stemmer`: ASCII upper case folded; a long word keeps its first and last 10 bytes
/// (3 when it has a digit).
fn copy_stemmer(z_in: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = z_in.iter().map(u8::to_ascii_lowercase).collect();
    let has_digit = z_in.iter().any(u8::is_ascii_digit);
    let mx = if has_digit { 3 } else { 10 };
    if z_in.len() > mx * 2 {
        let tail = out.split_off(z_in.len() - mx);
        out.truncate(mx);
        out.extend_from_slice(&tail);
    }
    out
}

/// `porter_stemmer`.
pub(super) fn fts3_stem(z_in: &[u8]) -> Vec<u8> {
    let n = z_in.len();
    if !(3..21).contains(&n) || !z_in.iter().all(u8::is_ascii_alphabetic) {
        return copy_stemmer(z_in);
    }
    let mut w = Rev { buf: [0; 28], z: 0 };
    // zReverse[22 - i] = zIn[i]; the word starts at j + 1 = 22 - n + 1.
    for (i, &c) in z_in.iter().enumerate() {
        if let Some(s) = w.buf.get_mut(22 - i) {
            *s = c.to_ascii_lowercase();
        }
    }
    w.z = 23 - n;

    // Step 1a
    if w.c(0) == b's'
        && !stem(&mut w, b"sess", b"ss", None)
        && !stem(&mut w, b"sei", b"i", None)
        && !stem(&mut w, b"ss", b"ss", None)
    {
        w.z += 1;
    }

    // Step 1b
    let z2 = w.z;
    if stem(&mut w, b"dee", b"ee", Some(m_gt_0)) {
        // The work was all in the test.
    } else if (stem(&mut w, b"gni", b"", Some(has_vowel))
        || stem(&mut w, b"de", b"", Some(has_vowel)))
        && w.z != z2
    {
        if stem(&mut w, b"ta", b"ate", None)
            || stem(&mut w, b"lb", b"ble", None)
            || stem(&mut w, b"zi", b"ize", None)
        {
            // The work was all in the test.
        } else if double_consonant(&w.buf, w.z) && !matches!(w.c(0), b'l' | b's' | b'z') {
            w.z += 1;
        } else if m_eq_1(&w.buf, w.z) && star_oh(&w.buf, w.z) {
            w.z -= 1;
            if let Some(s) = w.buf.get_mut(w.z) {
                *s = b'e';
            }
        }
    }

    // Step 1c
    if w.c(0) == b'y'
        && has_vowel(&w.buf, w.z + 1)
        && let Some(s) = w.buf.get_mut(w.z)
    {
        *s = b'i';
    }

    // Step 2
    let g0: Option<Cond> = Some(m_gt_0);
    match w.c(1) {
        b'a' => {
            if !stem(&mut w, b"lanoita", b"ate", g0) {
                stem(&mut w, b"lanoit", b"tion", g0);
            }
        }
        b'c' => {
            if !stem(&mut w, b"icne", b"ence", g0) {
                stem(&mut w, b"icna", b"ance", g0);
            }
        }
        b'e' => {
            stem(&mut w, b"rezi", b"ize", g0);
        }
        b'g' => {
            stem(&mut w, b"igol", b"log", g0);
        }
        b'l' => {
            if !stem(&mut w, b"ilb", b"ble", g0)
                && !stem(&mut w, b"illa", b"al", g0)
                && !stem(&mut w, b"iltne", b"ent", g0)
                && !stem(&mut w, b"ile", b"e", g0)
            {
                stem(&mut w, b"ilsuo", b"ous", g0);
            }
        }
        b'o' => {
            if !stem(&mut w, b"noitazi", b"ize", g0) && !stem(&mut w, b"noita", b"ate", g0) {
                stem(&mut w, b"rota", b"ate", g0);
            }
        }
        b's' => {
            if !stem(&mut w, b"msila", b"al", g0)
                && !stem(&mut w, b"ssenevi", b"ive", g0)
                && !stem(&mut w, b"ssenluf", b"ful", g0)
            {
                stem(&mut w, b"ssensuo", b"ous", g0);
            }
        }
        b't' if !stem(&mut w, b"itila", b"al", g0) && !stem(&mut w, b"itivi", b"ive", g0) => {
            stem(&mut w, b"itilib", b"ble", g0);
        }
        _ => {}
    }

    // Step 3
    match w.c(0) {
        b'e' => {
            if !stem(&mut w, b"etaci", b"ic", g0) && !stem(&mut w, b"evita", b"", g0) {
                stem(&mut w, b"ezila", b"al", g0);
            }
        }
        b'i' => {
            stem(&mut w, b"itici", b"ic", g0);
        }
        b'l' => {
            if !stem(&mut w, b"laci", b"ic", g0) {
                stem(&mut w, b"luf", b"", g0);
            }
        }
        b's' => {
            stem(&mut w, b"ssen", b"", g0);
        }
        _ => {}
    }

    // Step 4
    let g1: Option<Cond> = Some(m_gt_1);
    let gt1 = |w: &Rev, k: usize| m_gt_1(&w.buf, w.z + k);
    match w.c(1) {
        b'a' => {
            if w.c(0) == b'l' && gt1(&w, 2) {
                w.z += 2;
            }
        }
        b'c' => {
            if w.c(0) == b'e' && w.c(2) == b'n' && matches!(w.c(3), b'a' | b'e') && gt1(&w, 4) {
                w.z += 4;
            }
        }
        b'e' => {
            if w.c(0) == b'r' && gt1(&w, 2) {
                w.z += 2;
            }
        }
        b'i' => {
            if w.c(0) == b'c' && gt1(&w, 2) {
                w.z += 2;
            }
        }
        b'l' => {
            if w.c(0) == b'e' && w.c(2) == b'b' && matches!(w.c(3), b'a' | b'i') && gt1(&w, 4) {
                w.z += 4;
            }
        }
        b'n' => {
            if w.c(0) == b't' {
                if w.c(2) == b'a' {
                    if gt1(&w, 3) {
                        w.z += 3;
                    }
                } else if w.c(2) == b'e'
                    && !stem(&mut w, b"tneme", b"", g1)
                    && !stem(&mut w, b"tnem", b"", g1)
                {
                    stem(&mut w, b"tne", b"", g1);
                }
            }
        }
        b'o' => {
            if w.c(0) == b'u' {
                if gt1(&w, 2) {
                    w.z += 2;
                }
            } else if matches!(w.c(3), b's' | b't') {
                stem(&mut w, b"noi", b"", g1);
            }
        }
        b's' => {
            if w.c(0) == b'm' && w.c(2) == b'i' && gt1(&w, 3) {
                w.z += 3;
            }
        }
        b't' => {
            if !stem(&mut w, b"eta", b"", g1) {
                stem(&mut w, b"iti", b"", g1);
            }
        }
        b'u' => {
            if w.c(0) == b's' && w.c(2) == b'o' && gt1(&w, 3) {
                w.z += 3;
            }
        }
        b'v' | b'z' if w.c(0) == b'e' && w.c(2) == b'i' && gt1(&w, 3) => {
            w.z += 3;
        }
        _ => {}
    }

    // Step 5a
    if w.c(0) == b'e' && (gt1(&w, 1) || (m_eq_1(&w.buf, w.z + 1) && !star_oh(&w.buf, w.z + 1))) {
        w.z += 1;
    }

    // Step 5b
    if gt1(&w, 0) && w.c(0) == b'l' && w.c(1) == b'l' {
        w.z += 1;
    }

    // Flip the (NUL-terminated) reversed word back.
    let rest = w.buf.get(w.z..).unwrap_or_default();
    let len = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    rest.get(..len)
        .unwrap_or_default()
        .iter()
        .rev()
        .copied()
        .collect()
}

// ---------------------------------------------------------------------------------------
// fts5_tokenize.c
// ---------------------------------------------------------------------------------------

/// `FTS5_PORTER_MAX_TOKEN`.
const FTS5_PORTER_MAX_TOKEN: usize = 64;

fn f5_is_vowel(c: u8, y_is_vowel: bool) -> bool {
    matches!(c, b'a' | b'e' | b'i' | b'o' | b'u') || (y_is_vowel && c == b'y')
}

/// `fts5PorterGobbleVC`: the length up to the end of the first vowel-consonant run, or 0.
fn gobble_vc(z: &[u8], prev_cons: bool) -> usize {
    let n = z.len();
    let mut cons = prev_cons;
    let mut i = 0;
    while i < n {
        cons = !f5_is_vowel(at(z, i), cons);
        if !cons {
            break;
        }
        i += 1;
    }
    i += 1;
    while i < n {
        cons = !f5_is_vowel(at(z, i), cons);
        if cons {
            return i + 1;
        }
        i += 1;
    }
    0
}

fn f5_m_gt0(z: &[u8]) -> bool {
    gobble_vc(z, false) != 0
}

fn f5_m_gt1(z: &[u8]) -> bool {
    let n = gobble_vc(z, false);
    n != 0 && gobble_vc(z.get(n..).unwrap_or_default(), true) != 0
}

fn f5_m_eq1(z: &[u8]) -> bool {
    let n = gobble_vc(z, false);
    n != 0 && gobble_vc(z.get(n..).unwrap_or_default(), true) == 0
}

/// `fts5Porter_Ostar`.
fn f5_ostar(z: &[u8]) -> bool {
    if matches!(z.last(), Some(b'w' | b'x' | b'y')) {
        return false;
    }
    let mut mask: u32 = 0;
    let mut cons = false;
    for &c in z {
        cons = !f5_is_vowel(c, cons);
        mask = (mask << 1).wrapping_add(u32::from(cons));
    }
    mask & 7 == 5
}

fn f5_m_gt1_s_or_t(z: &[u8]) -> bool {
    matches!(z.last(), Some(b's' | b't')) && f5_m_gt1(z)
}

/// `fts5Porter_Vowel` (`y` counts as a vowel after the first byte).
fn f5_vowel(z: &[u8]) -> bool {
    z.iter().enumerate().any(|(i, &c)| f5_is_vowel(c, i > 0))
}

type Cond5 = fn(&[u8]) -> bool;

/// One generated `fts5PorterStep*` function: the first rule whose suffix ends the word (with
/// at least one byte before it) is the only one tried; it is applied when its condition holds
/// for the stem. True when a rule was applied (the steps that report it).
fn f5_rules(buf: &mut Vec<u8>, rules: &[(&[u8], &[u8], Option<Cond5>)]) -> bool {
    for &(suffix, to, cond) in rules {
        if buf.len() > suffix.len() && buf.ends_with(suffix) {
            let stem = buf.len() - suffix.len();
            if cond.is_none_or(|c| c(buf.get(..stem).unwrap_or_default())) {
                buf.truncate(stem);
                buf.extend_from_slice(to);
                return true;
            }
            return false;
        }
    }
    false
}

const STEP2: &[(&[u8], &[u8], Option<Cond5>)] = &[
    (b"ational", b"ate", Some(f5_m_gt0)),
    (b"tional", b"tion", Some(f5_m_gt0)),
    (b"enci", b"ence", Some(f5_m_gt0)),
    (b"anci", b"ance", Some(f5_m_gt0)),
    (b"izer", b"ize", Some(f5_m_gt0)),
    (b"logi", b"log", Some(f5_m_gt0)),
    (b"bli", b"ble", Some(f5_m_gt0)),
    (b"alli", b"al", Some(f5_m_gt0)),
    (b"entli", b"ent", Some(f5_m_gt0)),
    (b"eli", b"e", Some(f5_m_gt0)),
    (b"ousli", b"ous", Some(f5_m_gt0)),
    (b"ization", b"ize", Some(f5_m_gt0)),
    (b"ation", b"ate", Some(f5_m_gt0)),
    (b"ator", b"ate", Some(f5_m_gt0)),
    (b"alism", b"al", Some(f5_m_gt0)),
    (b"iveness", b"ive", Some(f5_m_gt0)),
    (b"fulness", b"ful", Some(f5_m_gt0)),
    (b"ousness", b"ous", Some(f5_m_gt0)),
    (b"aliti", b"al", Some(f5_m_gt0)),
    (b"iviti", b"ive", Some(f5_m_gt0)),
    (b"biliti", b"ble", Some(f5_m_gt0)),
];

const STEP3: &[(&[u8], &[u8], Option<Cond5>)] = &[
    (b"ical", b"ic", Some(f5_m_gt0)),
    (b"ness", b"", Some(f5_m_gt0)),
    (b"icate", b"ic", Some(f5_m_gt0)),
    (b"iciti", b"ic", Some(f5_m_gt0)),
    (b"ful", b"", Some(f5_m_gt0)),
    (b"ative", b"", Some(f5_m_gt0)),
    (b"alize", b"al", Some(f5_m_gt0)),
];

const STEP4: &[(&[u8], &[u8], Option<Cond5>)] = &[
    (b"al", b"", Some(f5_m_gt1)),
    (b"ance", b"", Some(f5_m_gt1)),
    (b"ence", b"", Some(f5_m_gt1)),
    (b"er", b"", Some(f5_m_gt1)),
    (b"ic", b"", Some(f5_m_gt1)),
    (b"able", b"", Some(f5_m_gt1)),
    (b"ible", b"", Some(f5_m_gt1)),
    (b"ant", b"", Some(f5_m_gt1)),
    (b"ement", b"", Some(f5_m_gt1)),
    (b"ment", b"", Some(f5_m_gt1)),
    (b"ent", b"", Some(f5_m_gt1)),
    (b"ion", b"", Some(f5_m_gt1_s_or_t)),
    (b"ou", b"", Some(f5_m_gt1)),
    (b"ism", b"", Some(f5_m_gt1)),
    (b"ate", b"", Some(f5_m_gt1)),
    (b"iti", b"", Some(f5_m_gt1)),
    (b"ous", b"", Some(f5_m_gt1)),
    (b"ive", b"", Some(f5_m_gt1)),
    (b"ize", b"", Some(f5_m_gt1)),
];

const STEP1B: &[(&[u8], &[u8], Option<Cond5>)] = &[
    (b"eed", b"ee", Some(f5_m_gt0)),
    (b"ed", b"", Some(f5_vowel)),
    (b"ing", b"", Some(f5_vowel)),
];

const STEP1B2: &[(&[u8], &[u8], Option<Cond5>)] = &[
    (b"at", b"ate", None),
    (b"bl", b"ble", None),
    (b"iz", b"ize", None),
];

/// `fts5PorterCb`: the stem of one token of the parent tokenizer.
pub(super) fn fts5_stem(tok: &[u8]) -> Vec<u8> {
    if tok.len() > FTS5_PORTER_MAX_TOKEN || tok.len() < 3 {
        return tok.to_vec();
    }
    let mut b = tok.to_vec();
    let last = |b: &[u8], k: usize| -> u8 {
        b.len()
            .checked_sub(k)
            .and_then(|i| b.get(i).copied())
            .unwrap_or(0)
    };

    // Step 1A
    let n = b.len();
    if last(&b, 1) == b's' {
        if last(&b, 2) == b'e' {
            if (n > 4 && last(&b, 4) == b's' && last(&b, 3) == b's')
                || (n > 3 && last(&b, 3) == b'i')
            {
                b.truncate(n - 2);
            } else {
                b.truncate(n - 1);
            }
        } else if last(&b, 2) != b's' {
            b.truncate(n - 1);
        }
    }

    // Step 1B ("eed" reports no change; "ed"/"ing" do)
    let ends_eed = b.len() > 3 && b.ends_with(b"eed");
    if f5_rules(&mut b, STEP1B) && !ends_eed && !f5_rules(&mut b, STEP1B2) {
        let c = last(&b, 1);
        if !f5_is_vowel(c, false) && !matches!(c, b'l' | b's' | b'z') && c == last(&b, 2) {
            b.pop();
        } else if f5_m_eq1(&b) && f5_ostar(&b) {
            b.push(b'e');
        }
    }

    // Step 1C
    if last(&b, 1) == b'y'
        && f5_vowel(b.get(..b.len().saturating_sub(1)).unwrap_or_default())
        && let Some(s) = b.last_mut()
    {
        *s = b'i';
    }

    // Steps 2 to 4
    f5_rules(&mut b, STEP2);
    f5_rules(&mut b, STEP3);
    f5_rules(&mut b, STEP4);

    // Step 5a
    if last(&b, 1) == b'e' {
        let stem = b.get(..b.len() - 1).unwrap_or_default();
        if f5_m_gt1(stem) || (f5_m_eq1(stem) && !f5_ostar(stem)) {
            b.pop();
        }
    }

    // Step 5b
    if b.len() > 1
        && last(&b, 1) == b'l'
        && last(&b, 2) == b'l'
        && f5_m_gt1(b.get(..b.len() - 1).unwrap_or_default())
    {
        b.pop();
    }
    b
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::super::tok::Tokenizer;

    fn toks(t: &Tokenizer, s: &str) -> String {
        t.tokens(s.as_bytes())
            .into_iter()
            .map(|(t, _)| String::from_utf8_lossy(&t).into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Tokens of SQLite 3.53 (fts3tokenize(porter), fts5vocab 'instance' over `porter` and
    /// `porter ascii`); the two stemmers differ at the edges (copy stemmer, `sses`, `y`).
    #[test]
    fn porter_tokens_as_sqlite() {
        let p3 = Tokenizer::fts3("porter", &["ignored".into()]).unwrap();
        let p5 = Tokenizer::fts5(&["porter".into()]).unwrap();
        let p5a = Tokenizer::fts5(&["porter".into(), "ascii".into()]).unwrap();
        let cases: &[(&str, &str, &str, &str)] = &[
            ("1234567", "123567", "1234567", "1234567"),
            ("CONNECTIONS", "connect", "connect", "connect"),
            (
                "DigitallySignedStruct",
                "digitallysgnedstruct",
                "digitallysignedstruct",
                "digitallysignedstruct",
            ),
            ("Héllo", "héllo", "hello", "héllo"),
            ("__init__", "__init__", "init", "init"),
            ("a_b", "a_b", "a b", "a b"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "abcdefghijqrstuvwxyz",
                "abcdefghijklmnopqrstuvwxyz",
                "abcdefghijklmnopqrstuvwxyz",
            ),
            ("agreed", "agre", "agre", "agre"),
            (
                "ellxdbemwfulnessfulness",
                "ellxdbemwfessfulness",
                "ellxdbemwfulness",
                "ellxdbemwfulness",
            ),
            ("feed", "feed", "feed", "feed"),
            (
                "itlutzwationaliveness",
                "itlutzwatinaliveness",
                "itlutzwational",
                "itlutzwational",
            ),
            ("iyayyed", "iyayi", "iyai", "iyai"),
            (
                "rabyttxrxizationalism",
                "rabyttxrxiationalism",
                "rabyttxrxization",
                "rabyttxrxization",
            ),
            (
                "readTemporaryCacheFile",
                "readtemporycachefile",
                "readtemporarycachefil",
                "readtemporarycachefil",
            ),
            ("running123", "run123", "running123", "running123"),
            ("sized", "size", "size", "size"),
            ("skies", "ski", "ski", "ski"),
            ("sky", "sky", "sky", "sky"),
            ("sses", "ss", "sse", "sse"),
            ("straße", "straße", "straß", "straß"),
            (
                "tydnwdlicbilitiational",
                "tydnwdlicbitiational",
                "tydnwdlicbiliti",
                "tydnwdlicbiliti",
            ),
            ("yy", "yy", "yy", "yy"),
            (
                "über_long_word_with_ünïcode",
                "über_long_ünïcode",
                "uber long word with unicod",
                "über long word with ünïcode",
            ),
            (
                "relational happily, hopping-troubled",
                "relat happili hop troubl",
                "relat happili hop troubl",
                "relat happili hop troubl",
            ),
        ];
        for &(w, want3, want5, want5a) in cases {
            assert_eq!(toks(&p3, w), want3, "fts3 {w}");
            assert_eq!(toks(&p5, w), want5, "fts5 {w}");
            assert_eq!(toks(&p5a, w), want5a, "fts5 ascii {w}");
        }
    }

    /// Checks the tokenizers against a TSV written by SQLite (`word`, fts3tokenize(porter)
    /// tokens, fts5 `porter` tokens, fts5 `porter ascii` tokens; fts5vocab 'instance'):
    /// `FTSCK_PORTER_ORACLE=/path/oracle.tsv cargo test -- --ignored porter_oracle`.
    #[test]
    #[ignore = "needs an oracle file written by SQLite"]
    fn porter_oracle() {
        let path = std::env::var("FTSCK_PORTER_ORACLE").unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        let p3 = Tokenizer::fts3("porter", &[]).unwrap();
        let p5 = Tokenizer::fts5(&["porter".into()]).unwrap();
        let p5a = Tokenizer::fts5(&["porter".into(), "ascii".into()]).unwrap();
        let mut bad = 0;
        let mut n = 0;
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            n += 1;
            for (t, want, which) in [
                (&p3, f[1], "fts3"),
                (&p5, f[2], "fts5"),
                (&p5a, f[3], "fts5a"),
            ] {
                let got = toks(t, f[0]);
                if got != want {
                    bad += 1;
                    if bad < 40 {
                        eprintln!("{which} {:?}: got {got:?} want {want:?}", f[0]);
                    }
                }
            }
        }
        assert_eq!(bad, 0, "{bad} mismatches in {n} words");
    }
}
