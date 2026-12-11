//! SQLite's tokenizer: a port of `sqlite3GetToken` (tokenize.c) with the keyword table of
//! SQLite 3.54.1 (mkkeywordhash.c) and the token-class tweaks `sqlite3RunParser` applies to
//! WINDOW, OVER and FILTER.

/// Token codes (`TK_*` of parse.h, SQLite 3.54.1). Only the ones the parser uses are named.
pub mod tk {
    pub const SEMI: u8 = 1;
    pub const EXPLAIN: u8 = 2;
    pub const QUERY: u8 = 3;
    pub const PLAN: u8 = 4;
    pub const BEGIN: u8 = 5;
    pub const TRANSACTION: u8 = 6;
    pub const DEFERRED: u8 = 7;
    pub const IMMEDIATE: u8 = 8;
    pub const EXCLUSIVE: u8 = 9;
    pub const COMMIT: u8 = 10;
    pub const END: u8 = 11;
    pub const ROLLBACK: u8 = 12;
    pub const SAVEPOINT: u8 = 13;
    pub const RELEASE: u8 = 14;
    pub const TO: u8 = 15;
    pub const TABLE: u8 = 16;
    pub const CREATE: u8 = 17;
    pub const IF: u8 = 18;
    pub const NOT: u8 = 19;
    pub const EXISTS: u8 = 20;
    pub const TEMP: u8 = 21;
    pub const LP: u8 = 22;
    pub const RP: u8 = 23;
    pub const AS: u8 = 24;
    pub const COMMA: u8 = 25;
    pub const WITHOUT: u8 = 26;
    pub const ABORT: u8 = 27;
    pub const ACTION: u8 = 28;
    pub const AFTER: u8 = 29;
    pub const ANALYZE: u8 = 30;
    pub const ASC: u8 = 31;
    pub const ATTACH: u8 = 32;
    pub const BEFORE: u8 = 33;
    pub const BY: u8 = 34;
    pub const CASCADE: u8 = 35;
    pub const CAST: u8 = 36;
    pub const CONFLICT: u8 = 37;
    pub const DATABASE: u8 = 38;
    pub const DESC: u8 = 39;
    pub const DETACH: u8 = 40;
    pub const EACH: u8 = 41;
    pub const FAIL: u8 = 42;
    pub const OR: u8 = 43;
    pub const AND: u8 = 44;
    pub const IS: u8 = 45;
    pub const ISNOT: u8 = 46;
    pub const MATCH: u8 = 47;
    pub const LIKE_KW: u8 = 48;
    pub const BETWEEN: u8 = 49;
    pub const IN: u8 = 50;
    pub const ISNULL: u8 = 51;
    pub const NOTNULL: u8 = 52;
    pub const NE: u8 = 53;
    pub const EQ: u8 = 54;
    pub const GT: u8 = 55;
    pub const LE: u8 = 56;
    pub const LT: u8 = 57;
    pub const GE: u8 = 58;
    pub const ESCAPE: u8 = 59;
    pub const ID: u8 = 60;
    pub const COLUMNKW: u8 = 61;
    pub const DO: u8 = 62;
    pub const FOR: u8 = 63;
    pub const IGNORE: u8 = 64;
    pub const INITIALLY: u8 = 65;
    pub const INSTEAD: u8 = 66;
    pub const NO: u8 = 67;
    pub const KEY: u8 = 68;
    pub const OF: u8 = 69;
    pub const OFFSET: u8 = 70;
    pub const PRAGMA: u8 = 71;
    pub const RAISE: u8 = 72;
    pub const RECURSIVE: u8 = 73;
    pub const REPLACE: u8 = 74;
    pub const RESTRICT: u8 = 75;
    pub const ROW: u8 = 76;
    pub const ROWS: u8 = 77;
    pub const TRIGGER: u8 = 78;
    pub const VACUUM: u8 = 79;
    pub const VIEW: u8 = 80;
    pub const VIRTUAL: u8 = 81;
    pub const WITH: u8 = 82;
    pub const NULLS: u8 = 83;
    pub const FIRST: u8 = 84;
    pub const LAST: u8 = 85;
    pub const CURRENT: u8 = 86;
    pub const FOLLOWING: u8 = 87;
    pub const PARTITION: u8 = 88;
    pub const PRECEDING: u8 = 89;
    pub const RANGE: u8 = 90;
    pub const UNBOUNDED: u8 = 91;
    pub const EXCLUDE: u8 = 92;
    pub const GROUPS: u8 = 93;
    pub const OTHERS: u8 = 94;
    pub const TIES: u8 = 95;
    pub const GENERATED: u8 = 96;
    pub const ALWAYS: u8 = 97;
    pub const MATERIALIZED: u8 = 98;
    pub const REINDEX: u8 = 99;
    pub const RENAME: u8 = 100;
    pub const CTIME_KW: u8 = 101;
    pub const BITAND: u8 = 103;
    pub const BITOR: u8 = 104;
    pub const LSHIFT: u8 = 105;
    pub const RSHIFT: u8 = 106;
    pub const PLUS: u8 = 107;
    pub const MINUS: u8 = 108;
    pub const STAR: u8 = 109;
    pub const SLASH: u8 = 110;
    pub const REM: u8 = 111;
    pub const CONCAT: u8 = 112;
    pub const PTR: u8 = 113;
    pub const COLLATE: u8 = 114;
    pub const BITNOT: u8 = 115;
    pub const ON: u8 = 116;
    pub const INDEXED: u8 = 117;
    pub const STRING: u8 = 118;
    pub const JOIN_KW: u8 = 119;
    pub const CONSTRAINT: u8 = 120;
    pub const DEFAULT: u8 = 121;
    pub const NULL: u8 = 122;
    pub const PRIMARY: u8 = 123;
    pub const UNIQUE: u8 = 124;
    pub const CHECK: u8 = 125;
    pub const REFERENCES: u8 = 126;
    pub const AUTOINCR: u8 = 127;
    pub const INSERT: u8 = 128;
    pub const DELETE: u8 = 129;
    pub const UPDATE: u8 = 130;
    pub const SET: u8 = 131;
    pub const DEFERRABLE: u8 = 132;
    pub const FOREIGN: u8 = 133;
    pub const DROP: u8 = 134;
    pub const UNION: u8 = 135;
    pub const ALL: u8 = 136;
    pub const EXCEPT: u8 = 137;
    pub const INTERSECT: u8 = 138;
    pub const SELECT: u8 = 139;
    pub const VALUES: u8 = 140;
    pub const DISTINCT: u8 = 141;
    pub const DOT: u8 = 142;
    pub const FROM: u8 = 143;
    pub const JOIN: u8 = 144;
    pub const USING: u8 = 145;
    pub const ORDER: u8 = 146;
    pub const GROUP: u8 = 147;
    pub const HAVING: u8 = 148;
    pub const LIMIT: u8 = 149;
    pub const WHERE: u8 = 150;
    pub const RETURNING: u8 = 151;
    pub const INTO: u8 = 152;
    pub const NOTHING: u8 = 153;
    pub const FLOAT: u8 = 154;
    pub const BLOB: u8 = 155;
    pub const INTEGER: u8 = 156;
    pub const VARIABLE: u8 = 157;
    pub const CASE: u8 = 158;
    pub const WHEN: u8 = 159;
    pub const THEN: u8 = 160;
    pub const ELSE: u8 = 161;
    pub const INDEX: u8 = 162;
    pub const ALTER: u8 = 163;
    pub const ADD: u8 = 164;
    pub const WINDOW: u8 = 165;
    pub const OVER: u8 = 166;
    pub const FILTER: u8 = 167;
    pub const COLUMN: u8 = 168;
    pub const AGG_FUNCTION: u8 = 169;
    pub const TRUEFALSE: u8 = 171;
    pub const FUNCTION: u8 = 172;
    pub const UPLUS: u8 = 173;
    pub const UMINUS: u8 = 174;
    pub const TRUTH: u8 = 175;
    pub const VECTOR: u8 = 177;
    pub const ASTERISK: u8 = 180;
    pub const QNUMBER: u8 = 183;
    pub const SPACE: u8 = 184;
    pub const COMMENT: u8 = 185;
    pub const ILLEGAL: u8 = 186;
    // Expression-only codes of this crate (never produced by the tokenizer).
    pub const EXISTS_E: u8 = 200;
    pub const SELECT_E: u8 = 201;
    pub const IN_E: u8 = 202;
    pub const RAISE_E: u8 = 203;
    pub const COLLATE_E: u8 = 204;
    pub const CAST_E: u8 = 205;
    pub const BETWEEN_E: u8 = 206;
    pub const CASE_E: u8 = 207;
}

/// The keywords of SQLite 3.54.1 with their token codes (mkkeywordhash.c, default options).
const KEYWORDS: &[(&str, u8)] = &[
    ("ABORT", tk::ABORT),
    ("ACTION", tk::ACTION),
    ("ADD", tk::ADD),
    ("AFTER", tk::AFTER),
    ("ALL", tk::ALL),
    ("ALTER", tk::ALTER),
    ("ALWAYS", tk::ALWAYS),
    ("ANALYZE", tk::ANALYZE),
    ("AND", tk::AND),
    ("AS", tk::AS),
    ("ASC", tk::ASC),
    ("ATTACH", tk::ATTACH),
    ("AUTOINCREMENT", tk::AUTOINCR),
    ("BEFORE", tk::BEFORE),
    ("BEGIN", tk::BEGIN),
    ("BETWEEN", tk::BETWEEN),
    ("BY", tk::BY),
    ("CASCADE", tk::CASCADE),
    ("CASE", tk::CASE),
    ("CAST", tk::CAST),
    ("CHECK", tk::CHECK),
    ("COLLATE", tk::COLLATE),
    ("COLUMN", tk::COLUMNKW),
    ("COMMIT", tk::COMMIT),
    ("CONFLICT", tk::CONFLICT),
    ("CONSTRAINT", tk::CONSTRAINT),
    ("CREATE", tk::CREATE),
    ("CROSS", tk::JOIN_KW),
    ("CURRENT", tk::CURRENT),
    ("CURRENT_DATE", tk::CTIME_KW),
    ("CURRENT_TIME", tk::CTIME_KW),
    ("CURRENT_TIMESTAMP", tk::CTIME_KW),
    ("DATABASE", tk::DATABASE),
    ("DEFAULT", tk::DEFAULT),
    ("DEFERRABLE", tk::DEFERRABLE),
    ("DEFERRED", tk::DEFERRED),
    ("DELETE", tk::DELETE),
    ("DESC", tk::DESC),
    ("DETACH", tk::DETACH),
    ("DISTINCT", tk::DISTINCT),
    ("DO", tk::DO),
    ("DROP", tk::DROP),
    ("EACH", tk::EACH),
    ("ELSE", tk::ELSE),
    ("END", tk::END),
    ("ESCAPE", tk::ESCAPE),
    ("EXCEPT", tk::EXCEPT),
    ("EXCLUDE", tk::EXCLUDE),
    ("EXCLUSIVE", tk::EXCLUSIVE),
    ("EXISTS", tk::EXISTS),
    ("EXPLAIN", tk::EXPLAIN),
    ("FAIL", tk::FAIL),
    ("FILTER", tk::FILTER),
    ("FIRST", tk::FIRST),
    ("FOLLOWING", tk::FOLLOWING),
    ("FOR", tk::FOR),
    ("FOREIGN", tk::FOREIGN),
    ("FROM", tk::FROM),
    ("FULL", tk::JOIN_KW),
    ("GENERATED", tk::GENERATED),
    ("GLOB", tk::LIKE_KW),
    ("GROUP", tk::GROUP),
    ("GROUPS", tk::GROUPS),
    ("HAVING", tk::HAVING),
    ("IF", tk::IF),
    ("IGNORE", tk::IGNORE),
    ("IMMEDIATE", tk::IMMEDIATE),
    ("IN", tk::IN),
    ("INDEX", tk::INDEX),
    ("INDEXED", tk::INDEXED),
    ("INITIALLY", tk::INITIALLY),
    ("INNER", tk::JOIN_KW),
    ("INSERT", tk::INSERT),
    ("INSTEAD", tk::INSTEAD),
    ("INTERSECT", tk::INTERSECT),
    ("INTO", tk::INTO),
    ("IS", tk::IS),
    ("ISNULL", tk::ISNULL),
    ("JOIN", tk::JOIN),
    ("KEY", tk::KEY),
    ("LAST", tk::LAST),
    ("LEFT", tk::JOIN_KW),
    ("LIKE", tk::LIKE_KW),
    ("LIMIT", tk::LIMIT),
    ("MATCH", tk::MATCH),
    ("MATERIALIZED", tk::MATERIALIZED),
    ("NATURAL", tk::JOIN_KW),
    ("NO", tk::NO),
    ("NOT", tk::NOT),
    ("NOTHING", tk::NOTHING),
    ("NOTNULL", tk::NOTNULL),
    ("NULL", tk::NULL),
    ("NULLS", tk::NULLS),
    ("OF", tk::OF),
    ("OFFSET", tk::OFFSET),
    ("ON", tk::ON),
    ("OR", tk::OR),
    ("ORDER", tk::ORDER),
    ("OTHERS", tk::OTHERS),
    ("OUTER", tk::JOIN_KW),
    ("OVER", tk::OVER),
    ("PARTITION", tk::PARTITION),
    ("PLAN", tk::PLAN),
    ("PRAGMA", tk::PRAGMA),
    ("PRECEDING", tk::PRECEDING),
    ("PRIMARY", tk::PRIMARY),
    ("QUERY", tk::QUERY),
    ("RAISE", tk::RAISE),
    ("RANGE", tk::RANGE),
    ("RECURSIVE", tk::RECURSIVE),
    ("REFERENCES", tk::REFERENCES),
    ("REGEXP", tk::LIKE_KW),
    ("REINDEX", tk::REINDEX),
    ("RELEASE", tk::RELEASE),
    ("RENAME", tk::RENAME),
    ("REPLACE", tk::REPLACE),
    ("RESTRICT", tk::RESTRICT),
    ("RETURNING", tk::RETURNING),
    ("RIGHT", tk::JOIN_KW),
    ("ROLLBACK", tk::ROLLBACK),
    ("ROW", tk::ROW),
    ("ROWS", tk::ROWS),
    ("SAVEPOINT", tk::SAVEPOINT),
    ("SELECT", tk::SELECT),
    ("SET", tk::SET),
    ("TABLE", tk::TABLE),
    ("TEMP", tk::TEMP),
    ("TEMPORARY", tk::TEMP),
    ("THEN", tk::THEN),
    ("TIES", tk::TIES),
    ("TO", tk::TO),
    ("TRANSACTION", tk::TRANSACTION),
    ("TRIGGER", tk::TRIGGER),
    ("UNBOUNDED", tk::UNBOUNDED),
    ("UNION", tk::UNION),
    ("UNIQUE", tk::UNIQUE),
    ("UPDATE", tk::UPDATE),
    ("USING", tk::USING),
    ("VACUUM", tk::VACUUM),
    ("VALUES", tk::VALUES),
    ("VIEW", tk::VIEW),
    ("VIRTUAL", tk::VIRTUAL),
    ("WHEN", tk::WHEN),
    ("WHERE", tk::WHERE),
    ("WINDOW", tk::WINDOW),
    ("WITH", tk::WITH),
    ("WITHOUT", tk::WITHOUT),
];

/// The token codes the grammar lets fall back to ID (`%fallback ID`, the `yyFallback` table).
pub fn falls_back_to_id(t: u8) -> bool {
    matches!(t, 2..=5 | 7..=9 | 11..=14 | 18 | 21 | 26..=42 | 47 | 48 | 61..=101)
}

/// SQLite's `aiClass[]` (ASCII).
const AI_CLASS: [u8; 256] = {
    let head: [u8; 128] = [
        29, 28, 28, 28, 28, 28, 28, 28, 28, 7, 7, 28, 7, 7, 28, 28, // 0x
        28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, // 1x
        7, 15, 8, 5, 4, 22, 24, 8, 17, 18, 21, 20, 23, 11, 26, 16, // 2x
        3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 5, 19, 12, 14, 13, 6, // 3x
        5, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 4x
        1, 1, 1, 1, 1, 1, 1, 1, 0, 2, 2, 9, 28, 28, 28, 2, // 5x
        8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 6x
        1, 1, 1, 1, 1, 1, 1, 1, 0, 2, 2, 28, 10, 28, 25, 28, // 7x
    ];
    let mut t = [27u8; 256];
    let mut i = 0;
    #[allow(clippy::indexing_slicing)] // const context: the bounds are the array lengths
    while i < 128 {
        t[i] = head[i];
        i += 1;
    }
    #[allow(clippy::indexing_slicing)]
    {
        t[0xef] = 30;
    }
    t
};

const CC_X: u8 = 0;
const CC_KYWD0: u8 = 1;
const CC_KYWD: u8 = 2;
const CC_DIGIT: u8 = 3;
const CC_DOLLAR: u8 = 4;
const CC_VARALPHA: u8 = 5;
const CC_VARNUM: u8 = 6;
const CC_SPACE: u8 = 7;
const CC_QUOTE: u8 = 8;
const CC_QUOTE2: u8 = 9;
const CC_PIPE: u8 = 10;
const CC_MINUS: u8 = 11;
const CC_LT: u8 = 12;
const CC_GT: u8 = 13;
const CC_EQ: u8 = 14;
const CC_BANG: u8 = 15;
const CC_SLASH: u8 = 16;
const CC_LP: u8 = 17;
const CC_RP: u8 = 18;
const CC_SEMI: u8 = 19;
const CC_PLUS: u8 = 20;
const CC_STAR: u8 = 21;
const CC_PERCENT: u8 = 22;
const CC_COMMA: u8 = 23;
const CC_AND: u8 = 24;
const CC_TILDA: u8 = 25;
const CC_DOT: u8 = 26;
const CC_ID: u8 = 27;
const CC_NUL: u8 = 29;
const CC_BOM: u8 = 30;

fn class(c: u8) -> u8 {
    AI_CLASS.get(usize::from(c)).copied().unwrap_or(CC_ID)
}

/// `sqlite3Isspace`: space, \t, \n, \v, \f, \r.
pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `IdChar`: letters, digits, `_`, `$` and every byte >= 0x80.
pub fn is_id_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
}

/// `sqlite3Isquote`.
pub fn is_quote(c: u8) -> bool {
    matches!(c, b'"' | b'\'' | b'`' | b'[')
}

/// Keyword code of a bare word, or `TK_ID`.
pub fn keyword_code(word: &[u8]) -> u8 {
    if word.len() < 2 || word.len() > 17 {
        return tk::ID;
    }
    KEYWORDS
        .iter()
        .find(|(k, _)| k.as_bytes().eq_ignore_ascii_case(word))
        .map(|&(_, t)| t)
        .unwrap_or(tk::ID)
}

/// One token at the start of `z` (port of `sqlite3GetToken`): (token code, length in bytes).
/// The end of `z` behaves like SQLite's terminating NUL.
pub fn get_token(z: &[u8]) -> (u8, usize) {
    let at = |k: usize| -> u8 { z.get(k).copied().unwrap_or(0) };
    let c0 = at(0);
    let mut i: usize;
    match class(c0) {
        CC_SPACE => {
            i = 1;
            while is_space(at(i)) {
                i += 1;
            }
            return (tk::SPACE, i);
        }
        CC_MINUS => {
            if at(1) == b'-' {
                i = 2;
                while at(i) != 0 && at(i) != b'\n' {
                    i += 1;
                }
                return (tk::COMMENT, i);
            } else if at(1) == b'>' {
                return (tk::PTR, 2 + usize::from(at(2) == b'>'));
            }
            return (tk::MINUS, 1);
        }
        CC_LP => return (tk::LP, 1),
        CC_RP => return (tk::RP, 1),
        CC_SEMI => return (tk::SEMI, 1),
        CC_PLUS => return (tk::PLUS, 1),
        CC_STAR => return (tk::STAR, 1),
        CC_SLASH => {
            if at(1) != b'*' || at(2) == 0 {
                return (tk::SLASH, 1);
            }
            i = 3;
            let mut c = at(2);
            while (c != b'*' || at(i) != b'/') && {
                c = at(i);
                c != 0
            } {
                i += 1;
            }
            if c != 0 {
                i += 1;
            }
            return (tk::COMMENT, i);
        }
        CC_PERCENT => return (tk::REM, 1),
        CC_EQ => return (tk::EQ, 1 + usize::from(at(1) == b'=')),
        CC_LT => {
            return match at(1) {
                b'=' => (tk::LE, 2),
                b'>' => (tk::NE, 2),
                b'<' => (tk::LSHIFT, 2),
                _ => (tk::LT, 1),
            };
        }
        CC_GT => {
            return match at(1) {
                b'=' => (tk::GE, 2),
                b'>' => (tk::RSHIFT, 2),
                _ => (tk::GT, 1),
            };
        }
        CC_BANG => {
            return if at(1) != b'=' {
                (tk::ILLEGAL, 1)
            } else {
                (tk::NE, 2)
            };
        }
        CC_PIPE => {
            return if at(1) != b'|' {
                (tk::BITOR, 1)
            } else {
                (tk::CONCAT, 2)
            };
        }
        CC_COMMA => return (tk::COMMA, 1),
        CC_AND => return (tk::BITAND, 1),
        CC_TILDA => return (tk::BITNOT, 1),
        CC_QUOTE => {
            let delim = c0;
            i = 1;
            let mut c;
            while {
                c = at(i);
                c != 0
            } {
                if c == delim {
                    if at(i + 1) == delim {
                        i += 1;
                    } else {
                        break;
                    }
                }
                i += 1;
            }
            return if c == b'\'' {
                (tk::STRING, i + 1)
            } else if c != 0 {
                (tk::ID, i + 1)
            } else {
                (tk::ILLEGAL, i)
            };
        }
        CC_DOT if !at(1).is_ascii_digit() => return (tk::DOT, 1),
        CC_DOT | CC_DIGIT => return number(z),
        CC_QUOTE2 => {
            i = 1;
            let mut c = c0;
            while c != b']' && {
                c = at(i);
                c != 0
            } {
                i += 1;
            }
            return (if c == b']' { tk::ID } else { tk::ILLEGAL }, i);
        }
        CC_VARNUM => {
            i = 1;
            while at(i).is_ascii_digit() {
                i += 1;
            }
            return (tk::VARIABLE, i);
        }
        CC_DOLLAR | CC_VARALPHA => {
            let mut n = 0;
            let mut t = tk::VARIABLE;
            i = 1;
            loop {
                let c = at(i);
                if c == 0 {
                    break;
                }
                if is_id_char(c) {
                    n += 1;
                } else if c == b'(' && n > 0 {
                    loop {
                        i += 1;
                        let c = at(i);
                        if c == 0 || is_space(c) || c == b')' {
                            break;
                        }
                    }
                    if at(i) == b')' {
                        i += 1;
                    } else {
                        t = tk::ILLEGAL;
                    }
                    break;
                } else if c == b':' && at(i + 1) == b':' {
                    i += 1;
                } else {
                    break;
                }
                i += 1;
            }
            if n == 0 {
                t = tk::ILLEGAL;
            }
            return (t, i);
        }
        CC_KYWD0 => {
            if class(at(1)) > CC_KYWD {
                i = 1;
            } else {
                i = 2;
                while class(at(i)) <= CC_KYWD {
                    i += 1;
                }
                if is_id_char(at(i)) {
                    i += 1;
                } else {
                    return (keyword_code(z.get(..i).unwrap_or_default()), i);
                }
            }
        }
        CC_X => {
            if at(1) == b'\'' {
                let mut t = tk::BLOB;
                i = 2;
                while at(i).is_ascii_hexdigit() {
                    i += 1;
                }
                if at(i) != b'\'' || !i.is_multiple_of(2) {
                    t = tk::ILLEGAL;
                    while at(i) != 0 && at(i) != b'\'' {
                        i += 1;
                    }
                }
                if at(i) != 0 {
                    i += 1;
                }
                return (t, i);
            }
            i = 1;
        }
        CC_KYWD | CC_ID => i = 1,
        CC_BOM => {
            if at(1) == 0xbb && at(2) == 0xbf {
                return (tk::SPACE, 3);
            }
            i = 1;
        }
        CC_NUL => return (tk::ILLEGAL, 0),
        _ => return (tk::ILLEGAL, 1),
    }
    while is_id_char(at(i)) {
        i += 1;
    }
    (tk::ID, i)
}

fn number(z: &[u8]) -> (u8, usize) {
    let at = |k: usize| -> u8 { z.get(k).copied().unwrap_or(0) };
    let mut t = tk::INTEGER;
    let mut i: usize;
    if at(0) == b'0' && matches!(at(1), b'x' | b'X') && at(2).is_ascii_hexdigit() {
        i = 3;
        loop {
            if !at(i).is_ascii_hexdigit() {
                if at(i) == b'_' {
                    t = tk::QNUMBER;
                } else {
                    break;
                }
            }
            i += 1;
        }
    } else {
        i = 0;
        loop {
            if !at(i).is_ascii_digit() {
                if at(i) == b'_' {
                    t = tk::QNUMBER;
                } else {
                    break;
                }
            }
            i += 1;
        }
        if at(i) == b'.' {
            if t == tk::INTEGER {
                t = tk::FLOAT;
            }
            i += 1;
            loop {
                if !at(i).is_ascii_digit() {
                    if at(i) == b'_' {
                        t = tk::QNUMBER;
                    } else {
                        break;
                    }
                }
                i += 1;
            }
        }
        if matches!(at(i), b'e' | b'E')
            && (at(i + 1).is_ascii_digit()
                || (matches!(at(i + 1), b'+' | b'-') && at(i + 2).is_ascii_digit()))
        {
            if t == tk::INTEGER {
                t = tk::FLOAT;
            }
            i += 2;
            loop {
                if !at(i).is_ascii_digit() {
                    if at(i) == b'_' {
                        t = tk::QNUMBER;
                    } else {
                        break;
                    }
                }
                i += 1;
            }
        }
    }
    while is_id_char(at(i)) {
        t = tk::ILLEGAL;
        i += 1;
    }
    (t, i)
}

/// One token of a statement, with its byte span in the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tok {
    pub t: u8,
    pub s: usize,
    pub e: usize,
}

/// `getToken` of tokenize.c: the next non-space token class and the bytes consumed, with
/// IDs, strings, join keywords and keywords that fall back to ID all reported as `TK_ID`.
fn peek_class(z: &[u8]) -> (u8, usize) {
    let mut i = 0;
    loop {
        let (t, n) = get_token(z.get(i..).unwrap_or_default());
        if n == 0 {
            return (t, i);
        }
        i += n;
        if t == tk::SPACE || t == tk::COMMENT {
            continue;
        }
        if t == tk::ID
            || t == tk::STRING
            || t == tk::JOIN_KW
            || t == tk::WINDOW
            || t == tk::OVER
            || falls_back_to_id(t)
        {
            return (tk::ID, i);
        }
        return (t, i);
    }
}

/// The next token at `rest` as `sqlite3RunParser` feeds it to the parser (`last` is the
/// previous token fed): WINDOW/OVER/FILTER reclassified (`analyzeWindowKeyword` and friends).
/// Spaces, comments and illegal tokens are returned as such. `n == 0` only at the end.
pub(crate) fn next_token(rest: &[u8], last: u8) -> (u8, usize) {
    let (mut t, n) = get_token(rest);
    match t {
        tk::WINDOW => {
            // analyzeWindowKeyword: WINDOW is a keyword only before "<name> AS".
            let after = rest.get(n..).unwrap_or_default();
            let (t1, n1) = peek_class(after);
            let (t2, _) = peek_class(after.get(n1..).unwrap_or_default());
            t = if t1 == tk::ID && t2 == tk::AS {
                tk::WINDOW
            } else {
                tk::ID
            };
        }
        tk::OVER => {
            let after = rest.get(n..).unwrap_or_default();
            let (next, _) = peek_class(after);
            t = if last == tk::RP && (next == tk::LP || next == tk::ID) {
                tk::OVER
            } else {
                tk::ID
            };
        }
        tk::FILTER => {
            let after = rest.get(n..).unwrap_or_default();
            t = if last == tk::RP && peek_class(after).0 == tk::LP {
                tk::FILTER
            } else {
                tk::ID
            };
        }
        _ => {}
    }
    (t, n)
}

/// Tokenize one statement the way `sqlite3RunParser` feeds the parser: spaces and comments
/// dropped, WINDOW/OVER/FILTER reclassified, and an error for an illegal token or a NUL.
/// Stops after the first `;` (which is returned).
#[cfg(test)]
pub fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let z = src.as_bytes();
    let mut out: Vec<Tok> = Vec::new();
    let mut i = 0;
    let mut last = 0u8;
    while i < z.len() {
        let rest = z.get(i..).unwrap_or_default();
        let (t, n) = next_token(rest, last);
        if n == 0 {
            return Err("unrecognized token".into());
        }
        match t {
            tk::SPACE | tk::COMMENT => {
                i += n;
                continue;
            }
            tk::ILLEGAL => return Err("unrecognized token".into()),
            _ => {}
        }
        out.push(Tok { t, s: i, e: i + n });
        last = t;
        i += n;
        if t == tk::SEMI {
            break;
        }
    }
    Ok(out)
}

/// `sqlite3Dequote`: strip one level of '..', "..", `..` or [..] quoting.
pub fn dequote(s: &str) -> String {
    let b = s.as_bytes();
    let Some(&q) = b.first() else {
        return String::new();
    };
    if !is_quote(q) {
        return s.to_string();
    }
    let close = if q == b'[' { b']' } else { q };
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 1;
    while let Some(&c) = b.get(i) {
        if c == close {
            if b.get(i + 1) == Some(&close) {
                out.push(close);
                i += 2;
                continue;
            }
            break;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// `sqlite3DbSpanDup`: the text between two offsets with surrounding `sqlite3Isspace`
/// characters removed.
pub fn span(src: &str, s: usize, e: usize) -> String {
    let b = src.as_bytes();
    let (mut s, mut e) = (s.min(b.len()), e.min(b.len()));
    while s < e && b.get(s).copied().is_some_and(is_space) {
        s += 1;
    }
    while e > s && b.get(e - 1).copied().is_some_and(is_space) {
        e -= 1;
    }
    src.get(s..e).unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(s: &str) -> Vec<u8> {
        tokenize(s)
            .unwrap_or_default()
            .iter()
            .map(|t| t.t)
            .collect()
    }

    #[test]
    fn basic_tokens() {
        assert_eq!(
            kinds("SELECT a, \"b\" FROM [t] WHERE x='y' -- c\n AND 1.5e3 <> 0x1F;"),
            [
                tk::SELECT,
                tk::ID,
                tk::COMMA,
                tk::ID,
                tk::FROM,
                tk::ID,
                tk::WHERE,
                tk::ID,
                tk::EQ,
                tk::STRING,
                tk::AND,
                tk::FLOAT,
                tk::NE,
                tk::INTEGER,
                tk::SEMI
            ]
        );
        assert!(tokenize("SELECT 'abc").is_err());
        assert!(tokenize("SELECT 12ab").is_err());
        assert_eq!(kinds("1_000"), [tk::QNUMBER]);
        assert_eq!(kinds("left LEFT cross"), [tk::JOIN_KW; 3]);
        assert_eq!(kinds("x'0A'"), [tk::BLOB]);
        assert!(tokenize("X'0'").is_err());
    }

    #[test]
    fn window_over_filter() {
        assert_eq!(kinds("window w AS"), [tk::WINDOW, tk::ID, tk::AS]);
        assert_eq!(kinds("window , x"), [tk::ID, tk::COMMA, tk::ID]);
        assert_eq!(
            kinds("f() over (x)"),
            [tk::ID, tk::LP, tk::RP, tk::OVER, tk::LP, tk::ID, tk::RP]
        );
        assert_eq!(kinds("a over"), [tk::ID, tk::ID]);
        assert_eq!(kinds("f() filter (x)").get(3), Some(&tk::FILTER));
    }

    #[test]
    fn dequote_and_span() {
        assert_eq!(dequote("\"a\"\"b\""), "a\"b");
        assert_eq!(dequote("[a]]"), "a]");
        assert_eq!(dequote("'it''s'"), "it's");
        assert_eq!(dequote("plain"), "plain");
        assert_eq!(span("  x /* c */ \n", 0, 13), "x /* c */");
    }
}
