//! The built-in tokenizers of the go-sqlite3 build that the full-text integrity checks run
//! over the content table: fts3/fts4 `simple` and `unicode61` (fts3_tokenizer1.c,
//! fts3_unicode.c), fts5 `unicode61`, `ascii` and `trigram` (fts5_tokenize.c), with the
//! Unicode tables of fts3_unicode2.c / fts5_unicode2.c (`tables.rs`, copied verbatim), and
//! the fts3/fts4 and fts5 `porter` tokenizers (`porter.rs`).

use super::porter::{fts3_porter_delim, fts3_stem, fts5_stem};
use super::tables::{
    DIA, DIA_CHAR, F5_BLOCK, F5_DATA, F5_MAP, FOLD, FOLD_OFF, FTS3_ALNUM, FTS3_ASCII,
};

fn at<T: Copy + Default>(a: &[T], i: usize) -> T {
    a.get(i).copied().unwrap_or_default()
}

/// `sqlite3Utf8Trans1`.
fn trans1(c: u32) -> u32 {
    match c {
        0xc0..=0xdf => c - 0xc0,
        0xe0..=0xef => c - 0xe0,
        0xf0..=0xf7 => c - 0xf0,
        0xf8..=0xfb => c - 0xf8,
        0xfc..=0xfd => c - 0xfc,
        _ => 0,
    }
}

/// `READ_UTF8` / `FTS3_READ_UTF8` / `FTS5_READ_UTF8`: one character at `*i`.
pub(super) fn read_utf8(z: &[u8], i: &mut usize) -> u32 {
    let mut c = u32::from(at(z, *i));
    *i += 1;
    if c >= 0xc0 {
        c = trans1(c);
        while *i < z.len() && at(z, *i) & 0xc0 == 0x80 {
            c = (c << 6) + (0x3f & u32::from(at(z, *i)));
            *i += 1;
        }
        if c < 0x80 || c & 0xFFFF_F800 == 0xD800 || c & 0xFFFF_FFFE == 0xFFFE {
            c = 0xFFFD;
        }
    }
    c
}

/// `WRITE_UTF8`.
pub(super) fn write_utf8(out: &mut Vec<u8>, c: u32) {
    if c < 0x80 {
        out.push((c & 0xff) as u8);
    } else if c < 0x800 {
        out.push(0xC0 + ((c >> 6) & 0x1F) as u8);
        out.push(0x80 + (c & 0x3F) as u8);
    } else if c < 0x10000 {
        out.push(0xE0 + ((c >> 12) & 0x0F) as u8);
        out.push(0x80 + ((c >> 6) & 0x3F) as u8);
        out.push(0x80 + (c & 0x3F) as u8);
    } else {
        out.push(0xF0 + ((c >> 18) & 0x07) as u8);
        out.push(0x80 + ((c >> 12) & 0x3F) as u8);
        out.push(0x80 + ((c >> 6) & 0x3F) as u8);
        out.push(0x80 + (c & 0x3F) as u8);
    }
}

/// `sqlite3FtsUnicodeIsalnum`.
pub(super) fn fts3_isalnum(c: u32) -> bool {
    if c < 128 {
        return at(&FTS3_ASCII, (c >> 5) as usize) & (1 << (c & 0x1F)) == 0;
    }
    if c >= (1 << 22) {
        return true;
    }
    let key = (c << 10) | 0x3FF;
    let mut res = 0usize;
    let (mut lo, mut hi) = (0i64, FTS3_ALNUM.len() as i64 - 1);
    while hi >= lo {
        let t = ((hi + lo) / 2) as usize;
        if key >= at(&FTS3_ALNUM, t) {
            res = t;
            lo = t as i64 + 1;
        } else {
            hi = t as i64 - 1;
        }
    }
    let e = at(&FTS3_ALNUM, res);
    c >= (e >> 10) + (e & 0x3FF)
}

/// `sqlite3FtsUnicodeIsdiacritic` / `sqlite3Fts5UnicodeIsdiacritic`.
pub(super) fn is_diacritic(c: u32) -> bool {
    let mask0: u32 = 0x08029FDF;
    let mask1: u32 = 0x000361F8;
    if !(768..=817).contains(&c) {
        return false;
    }
    if c < 768 + 32 {
        mask0 & (1 << (c - 768)) != 0
    } else {
        mask1 & (1 << (c - 768 - 32)) != 0
    }
}

/// `remove_diacritic` / `fts5_remove_diacritic`.
fn remove_diacritic(c: u32, complex: bool) -> u32 {
    let key = (c << 3) | 7;
    let mut res = 0usize;
    let (mut lo, mut hi) = (0i64, DIA.len() as i64 - 1);
    while hi >= lo {
        let t = ((hi + lo) / 2) as usize;
        if key >= u32::from(at(&DIA, t)) {
            res = t;
            lo = t as i64 + 1;
        } else {
            hi = t as i64 - 1;
        }
    }
    let ch = at(&DIA_CHAR, res);
    if !complex && ch & 0x80 != 0 {
        return c;
    }
    let d = u32::from(at(&DIA, res));
    if c > (d >> 3) + (d & 0x07) {
        c
    } else {
        u32::from(ch & 0x7F)
    }
}

/// `sqlite3FtsUnicodeFold` / `sqlite3Fts5UnicodeFold`.
pub(super) fn fold(c: u32, remove: u8) -> u32 {
    let mut ret = c;
    if c < 128 {
        if (65..=90).contains(&c) {
            ret = c + 32;
        }
    } else if c < 65536 {
        let mut res: i64 = -1;
        let (mut lo, mut hi) = (0i64, FOLD.len() as i64 - 1);
        while hi >= lo {
            let t = (hi + lo) / 2;
            if c >= u32::from(at(&FOLD, t as usize).0) {
                res = t;
                lo = t + 1;
            } else {
                hi = t - 1;
            }
        }
        if res >= 0 {
            let (code, flags, n) = at(&FOLD, res as usize);
            let (code, flags, n) = (u32::from(code), u32::from(flags), u32::from(n));
            if c < code + n && 0 == (0x01 & flags & (code ^ c)) {
                ret = (c + u32::from(at(&FOLD_OFF, (flags >> 1) as usize))) & 0xFFFF;
            }
        }
        if remove != 0 {
            ret = remove_diacritic(ret, remove == 2);
        }
    } else if (66560..66600).contains(&c) {
        ret = c + 40;
    }
    ret
}

/// `sqlite3Fts5UnicodeCategory`.
fn fts5_category(c: u32) -> usize {
    if c >= 1 << 20 {
        return 0;
    }
    let mut lo = i64::from(at(&F5_BLOCK, (c >> 16) as usize));
    let mut hi = i64::from(at(&F5_BLOCK, 1 + (c >> 16) as usize));
    let key = (c & 0xFFFF) as u16;
    let mut res: i64 = -1;
    while hi > lo {
        let t = (hi + lo) / 2;
        if key >= at(&F5_MAP, t as usize) {
            res = t;
            lo = t + 1;
        } else {
            hi = t;
        }
    }
    if res < 0 {
        return 0;
    }
    let (m, d) = (at(&F5_MAP, res as usize), at(&F5_DATA, res as usize));
    if u32::from(key) >= u32::from(m) + u32::from(d >> 5) {
        return 0;
    }
    let ret = usize::from(d & 0x1F);
    if ret != 30 {
        return ret;
    }
    if (key - m) & 1 != 0 { 5 } else { 9 }
}

/// `sqlite3Fts5UnicodeCatParse`; false for an unknown category.
fn cat_parse(z: &[u8], cats: &mut [bool; 32]) -> bool {
    cats[0] = true;
    let groups: &[(u8, &[(u8, usize)])] = &[
        (
            b'C',
            &[(b'c', 1), (b'f', 2), (b'n', 3), (b's', 4), (b'o', 31)],
        ),
        (
            b'L',
            &[
                (b'l', 5),
                (b'm', 6),
                (b'o', 7),
                (b't', 8),
                (b'u', 9),
                (b'C', 30),
            ],
        ),
        (b'M', &[(b'c', 10), (b'e', 11), (b'n', 12)]),
        (b'N', &[(b'd', 13), (b'l', 14), (b'o', 15)]),
        (
            b'P',
            &[
                (b'c', 16),
                (b'd', 17),
                (b'e', 18),
                (b'f', 19),
                (b'i', 20),
                (b'o', 21),
                (b's', 22),
            ],
        ),
        (b'S', &[(b'c', 23), (b'k', 24), (b'm', 25), (b'o', 26)]),
        (b'Z', &[(b'l', 27), (b'p', 28), (b's', 29)]),
    ];
    let (Some(&a), b) = (z.first(), z.get(1).copied().unwrap_or(0)) else {
        return false;
    };
    let Some((_, subs)) = groups.iter().find(|(g, _)| *g == a) else {
        return false;
    };
    if b == b'*' {
        for &(_, i) in subs.iter() {
            if let Some(x) = cats.get_mut(i) {
                *x = true;
            }
        }
        return true;
    }
    match subs.iter().find(|(s, _)| *s == b) {
        Some(&(_, i)) => {
            if let Some(x) = cats.get_mut(i) {
                *x = true;
            }
            true
        }
        None => false,
    }
}

/// A tokenizer: `tokens(text)` gives (token bytes, colocated) in order.
#[derive(Debug, Clone)]
pub(super) enum Tokenizer {
    /// fts3 `simple`: `delim[c]` for ASCII bytes.
    Simple { delim: [bool; 128] },
    /// fts3 `unicode61`.
    Unicode3 { remove: u8, exceptions: Vec<u32> },
    /// fts5 `unicode61`.
    Unicode5 {
        remove: u8,
        cats: [bool; 32],
        token_char: [bool; 128],
        exceptions: Vec<u32>,
    },
    /// fts5 `ascii`.
    Ascii { token_char: [bool; 128] },
    /// fts5 `trigram`.
    Trigram { fold: bool, remove: u8 },
    /// fts3/fts4 `porter` (its arguments are ignored).
    Porter3,
    /// fts5 `porter [parent tokenizer [args]]`: the parent's tokens, stemmed.
    Porter5 { parent: Box<Tokenizer> },
}

/// A tokenizer the build does not have, or arguments its xCreate refuses (the table cannot be
/// opened, so there is nothing to check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NotPorted;

impl Tokenizer {
    /// fts3/fts4 `tokenize=<name> <args>` (`sqlite3Fts3InitTokenizer`).
    pub(super) fn fts3(name: &str, args: &[String]) -> Result<Tokenizer, NotPorted> {
        match name.to_ascii_lowercase().as_str() {
            "simple" => {
                let mut delim = [false; 128];
                if let Some(d) = args.first() {
                    for &c in d.as_bytes() {
                        if let Some(x) = delim.get_mut(usize::from(c)) {
                            *x = true;
                        }
                    }
                } else {
                    for (i, d) in delim.iter_mut().enumerate().skip(1) {
                        *d = !(i as u8).is_ascii_alphanumeric();
                    }
                }
                Ok(Tokenizer::Simple { delim })
            }
            "unicode61" => {
                let mut remove = 1;
                let mut exceptions: Vec<u32> = Vec::new();
                for a in args {
                    match a.as_str() {
                        "remove_diacritics=1" => remove = 1,
                        "remove_diacritics=0" => remove = 0,
                        "remove_diacritics=2" => remove = 2,
                        _ => {
                            let (alnum, z) = if let Some(z) = a.strip_prefix("tokenchars=") {
                                (true, z)
                            } else if let Some(z) = a.strip_prefix("separators=") {
                                (false, z)
                            } else {
                                return Err(NotPorted);
                            };
                            let z = z.as_bytes();
                            let mut i = 0;
                            while i < z.len() {
                                let c = read_utf8(z, &mut i);
                                if fts3_isalnum(c) != alnum && !is_diacritic(c) {
                                    let pos = exceptions.partition_point(|&e| e < c);
                                    exceptions.insert(pos, c);
                                }
                            }
                        }
                    }
                }
                Ok(Tokenizer::Unicode3 { remove, exceptions })
            }
            "porter" => Ok(Tokenizer::Porter3),
            _ => Err(NotPorted),
        }
    }

    /// fts5 `tokenize='<name> <args>'` (`fts5ConfigParseSpecial` + the tokenizer's xCreate).
    pub(super) fn fts5(words: &[String]) -> Result<Tokenizer, NotPorted> {
        let name = words
            .first()
            .map(|w| w.to_ascii_lowercase())
            .unwrap_or_else(|| "unicode61".into());
        let args = words.get(1..).unwrap_or_default();
        if name == "porter" {
            // fts5PorterCreate: the first argument names the parent (default unicode61), the
            // rest are the parent's.
            let parent = Tokenizer::fts5(args)?;
            return Ok(Tokenizer::Porter5 {
                parent: Box::new(parent),
            });
        }
        if args.len() % 2 == 1 {
            return Err(NotPorted);
        }
        let pairs: Vec<(String, &str)> = args
            .chunks(2)
            .map(|p| {
                (
                    p.first()
                        .map(|k| k.to_ascii_lowercase())
                        .unwrap_or_default(),
                    p.get(1).map(String::as_str).unwrap_or_default(),
                )
            })
            .collect();
        match name.as_str() {
            "unicode61" => {
                let mut cats = [false; 32];
                let cat = pairs
                    .iter()
                    .rev()
                    .find(|(k, _)| k == "categories")
                    .map(|(_, v)| *v)
                    .unwrap_or("L* N* Co");
                let z = cat.as_bytes();
                let mut i = 0;
                while i < z.len() {
                    while matches!(z.get(i), Some(b' ' | b'\t')) {
                        i += 1;
                    }
                    if i < z.len() && !cat_parse(z.get(i..).unwrap_or_default(), &mut cats) {
                        return Err(NotPorted);
                    }
                    while i < z.len() && !matches!(z.get(i), Some(b' ' | b'\t')) {
                        i += 1;
                    }
                }
                let mut token_char = ascii_from_cats(&cats);
                let mut remove = 1u8;
                let mut exceptions: Vec<u32> = Vec::new();
                for (k, v) in &pairs {
                    match k.as_str() {
                        "remove_diacritics" => match v.as_bytes() {
                            [d @ b'0'..=b'2'] => remove = d - b'0',
                            _ => return Err(NotPorted),
                        },
                        "tokenchars" | "separators" => {
                            let tok = k == "tokenchars";
                            let z = v.as_bytes();
                            let mut i = 0;
                            while i < z.len() {
                                let c = read_utf8(z, &mut i);
                                if let Some(t) = token_char.get_mut(c as usize) {
                                    *t = tok;
                                } else if cat_of(&cats, c) != tok && !is_diacritic(c) {
                                    let pos = exceptions.partition_point(|&e| e <= c);
                                    exceptions.insert(pos, c);
                                }
                            }
                        }
                        "categories" => {}
                        _ => return Err(NotPorted),
                    }
                }
                Ok(Tokenizer::Unicode5 {
                    remove,
                    cats,
                    token_char,
                    exceptions,
                })
            }
            "ascii" => {
                let mut token_char = [false; 128];
                for (i, t) in token_char.iter_mut().enumerate() {
                    *t = (i as u8).is_ascii_alphanumeric();
                }
                for (k, v) in &pairs {
                    let tok = match k.as_str() {
                        "tokenchars" => true,
                        "separators" => false,
                        _ => return Err(NotPorted),
                    };
                    for &c in v.as_bytes() {
                        if let Some(t) = token_char.get_mut(usize::from(c)) {
                            *t = tok;
                        }
                    }
                }
                Ok(Tokenizer::Ascii { token_char })
            }
            "trigram" => {
                let mut fold = true;
                let mut remove = 0u8;
                for (k, v) in &pairs {
                    match (k.as_str(), v.as_bytes()) {
                        ("case_sensitive", [d @ (b'0' | b'1')]) => fold = *d == b'0',
                        ("remove_diacritics", [d @ (b'0' | b'1')]) => remove = d - b'0',
                        _ => return Err(NotPorted),
                    }
                }
                if remove == 1 && !fold {
                    return Err(NotPorted);
                }
                Ok(Tokenizer::Trigram { fold, remove })
            }
            _ => Err(NotPorted),
        }
    }

    /// The tokens of `z` (bytes, `FTS5_TOKEN_COLOCATED`).
    pub(super) fn tokens(&self, z: &[u8]) -> Vec<(Vec<u8>, bool)> {
        let mut out = Vec::new();
        match self {
            Tokenizer::Simple { delim } => {
                let is_delim =
                    |c: u8| c < 0x80 && delim.get(usize::from(c)).copied().unwrap_or(false);
                let mut i = 0;
                while i < z.len() {
                    while i < z.len() && is_delim(at(z, i)) {
                        i += 1;
                    }
                    let s = i;
                    while i < z.len() && !is_delim(at(z, i)) {
                        i += 1;
                    }
                    if i > s {
                        let t = z.get(s..i).unwrap_or_default().to_ascii_lowercase();
                        out.push((t, false));
                    }
                }
            }
            Tokenizer::Unicode3 { remove, exceptions } => {
                let alnum = |c: u32| fts3_isalnum(c) ^ exceptions.binary_search(&c).is_ok();
                let mut i = 0;
                loop {
                    let mut start = i;
                    let mut code = 0;
                    while i < z.len() {
                        code = read_utf8(z, &mut i);
                        if alnum(code) {
                            break;
                        }
                        start = i;
                    }
                    if start >= z.len() {
                        break;
                    }
                    let mut tok = Vec::new();
                    loop {
                        let o = fold(code, *remove);
                        if o != 0 {
                            write_utf8(&mut tok, o);
                        }
                        if i >= z.len() {
                            break;
                        }
                        code = read_utf8(z, &mut i);
                        if !(alnum(code) || is_diacritic(code)) {
                            break;
                        }
                    }
                    out.push((tok, false));
                }
            }
            Tokenizer::Unicode5 {
                remove,
                cats,
                token_char,
                exceptions,
            } => {
                let alnum = |c: u32| cat_of(cats, c) ^ exceptions.binary_search(&c).is_ok();
                let tc = |b: u8| token_char.get(usize::from(b)).copied().unwrap_or(false);
                let mut i = 0;
                'outer: loop {
                    // Find the start of the next token.
                    let mut first: Option<u32> = None;
                    loop {
                        if i >= z.len() {
                            break 'outer;
                        }
                        let b = at(z, i);
                        if b & 0x80 != 0 {
                            let c = read_utf8(z, &mut i);
                            if alnum(c) {
                                first = Some(c);
                                break;
                            }
                        } else {
                            if tc(b) {
                                break;
                            }
                            i += 1;
                        }
                    }
                    let mut tok = Vec::new();
                    if let Some(c) = first {
                        let c = fold(c, *remove);
                        if c != 0 {
                            write_utf8(&mut tok, c);
                        }
                    }
                    let mut started = first.is_some();
                    while i < z.len() {
                        let b = at(z, i);
                        if b & 0x80 != 0 {
                            if !started {
                                break;
                            }
                            let save = i;
                            let c = read_utf8(z, &mut i);
                            if alnum(c) || is_diacritic(c) {
                                let c = fold(c, *remove);
                                if c != 0 {
                                    write_utf8(&mut tok, c);
                                }
                            } else {
                                let _ = save;
                                break;
                            }
                        } else if !tc(b) {
                            break;
                        } else {
                            tok.push(b.to_ascii_lowercase());
                            i += 1;
                        }
                        started = true;
                    }
                    out.push((tok, false));
                }
            }
            Tokenizer::Ascii { token_char } => {
                let tc = |b: u8| {
                    b & 0x80 != 0 || token_char.get(usize::from(b)).copied().unwrap_or(false)
                };
                let mut i = 0;
                while i < z.len() {
                    while i < z.len() && !tc(at(z, i)) {
                        i += 1;
                    }
                    if i >= z.len() {
                        break;
                    }
                    let s = i;
                    while i < z.len() && tc(at(z, i)) {
                        i += 1;
                    }
                    out.push((z.get(s..i).unwrap_or_default().to_ascii_lowercase(), false));
                }
            }
            Tokenizer::Trigram { fold: f, remove } => {
                // fts5TriTokenize: every run of three characters (folded), as UTF-8.
                let mut chars: Vec<u32> = Vec::new();
                let mut i = 0;
                while i < z.len() {
                    let mut c = read_utf8(z, &mut i);
                    if *f {
                        c = fold(c, *remove);
                    }
                    if c != 0 {
                        chars.push(c);
                    }
                }
                for w in chars.windows(3) {
                    let mut t = Vec::new();
                    for &c in w {
                        write_utf8(&mut t, c);
                    }
                    out.push((t, false));
                }
            }
            Tokenizer::Porter3 => {
                // porterNext: runs of non-delimiter bytes, each through porter_stemmer.
                let mut i = 0;
                while i < z.len() {
                    while i < z.len() && fts3_porter_delim(at(z, i)) {
                        i += 1;
                    }
                    let s = i;
                    while i < z.len() && !fts3_porter_delim(at(z, i)) {
                        i += 1;
                    }
                    if i > s {
                        out.push((fts3_stem(z.get(s..i).unwrap_or_default()), false));
                    }
                }
            }
            Tokenizer::Porter5 { parent } => {
                for (t, colocated) in parent.tokens(z) {
                    out.push((fts5_stem(&t), colocated));
                }
            }
        }
        out
    }
}

/// `sqlite3Fts5UnicodeAscii`.
fn ascii_from_cats(cats: &[bool; 32]) -> [bool; 128] {
    let mut a = [false; 128];
    let mut i = 0usize;
    let mut t = 0usize;
    while i < 128 {
        let d = at(&F5_DATA, t);
        let tok = cats.get(usize::from(d & 0x1F)).copied().unwrap_or(false);
        let n = usize::from(d >> 5) + i;
        while i < 128 && i < n {
            if let Some(x) = a.get_mut(i) {
                *x = tok;
            }
            i += 1;
        }
        t += 1;
    }
    if let Some(x) = a.first_mut() {
        *x = false;
    }
    a
}

/// `aCategory[sqlite3Fts5UnicodeCategory(c)]`.
fn cat_of(cats: &[bool; 32], c: u32) -> bool {
    cats.get(fts5_category(c)).copied().unwrap_or(false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn unicode61_folds_and_removes_diacritics() {
        let t = Tokenizer::fts5(&[]).unwrap();
        let toks: Vec<Vec<u8>> = t
            .tokens("Héllo, WORLD ǅx".as_bytes())
            .into_iter()
            .map(|t| t.0)
            .collect();
        assert_eq!(
            toks,
            vec![
                b"hello".to_vec(),
                b"world".to_vec(),
                "ǆx".as_bytes().to_vec()
            ]
        );
        let t3 = Tokenizer::fts3("unicode61", &[]).unwrap();
        let toks: Vec<Vec<u8>> = t3
            .tokens("Héllo, WORLD".as_bytes())
            .into_iter()
            .map(|t| t.0)
            .collect();
        assert_eq!(toks, vec![b"hello".to_vec(), b"world".to_vec()]);
    }

    #[test]
    fn simple_and_trigram() {
        let s = Tokenizer::fts3("simple", &[]).unwrap();
        let toks: Vec<Vec<u8>> = s
            .tokens(b"Ab-cD e\xc3\xa9")
            .into_iter()
            .map(|t| t.0)
            .collect();
        assert_eq!(
            toks,
            vec![b"ab".to_vec(), b"cd".to_vec(), b"e\xc3\xa9".to_vec()]
        );
        let t = Tokenizer::fts5(&["trigram".into()]).unwrap();
        let toks: Vec<Vec<u8>> = t.tokens(b"ABcd").into_iter().map(|t| t.0).collect();
        assert_eq!(toks, vec![b"abc".to_vec(), b"bcd".to_vec()]);
    }
}
