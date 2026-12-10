//! The subset of `golang.org/x/net/dns/dnsmessage` (vendored in Go 1.27.3) the resolver
//! uses: building a query, and the incremental `Parser` with its exact acceptance rules.

/// `TypeA`.
pub const TYPE_A: u16 = 1;
/// `TypeCNAME`.
pub const TYPE_CNAME: u16 = 5;
/// `TypeTXT`.
pub const TYPE_TXT: u16 = 16;
/// `TypeAAAA`.
pub const TYPE_AAAA: u16 = 28;
/// `TypeSRV`.
pub const TYPE_SRV: u16 = 33;
/// `TypeOPT`.
pub const TYPE_OPT: u16 = 41;
/// `ClassINET`.
pub const CLASS_INET: u16 = 1;
/// `RCodeSuccess`.
pub const RCODE_SUCCESS: u16 = 0;
/// `RCodeServerFailure`.
pub const RCODE_SERVER_FAILURE: u16 = 2;
/// `RCodeNameError`.
pub const RCODE_NAME_ERROR: u16 = 3;

/// Parser errors (only whether one happened, and `ErrSectionDone`, matter to the
/// resolver).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PErr {
    /// `ErrSectionDone`.
    SectionDone,
    /// `ErrNotStarted`.
    NotStarted,
    /// Any unpacking error.
    Bad,
}

/// `Header` (the fields the resolver reads).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// `ID`.
    pub id: u16,
    /// `Response`.
    pub response: bool,
    /// `Authoritative`.
    pub authoritative: bool,
    /// `Truncated`.
    pub truncated: bool,
    /// `RecursionAvailable`.
    pub recursion_available: bool,
    /// `RCode`.
    pub rcode: u16,
}

/// `Question`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The name as text with a trailing dot (`Name.Data[:Length]`).
    pub name: Vec<u8>,
    /// `Type`.
    pub qtype: u16,
    /// `Class`.
    pub class: u16,
}

/// `ResourceHeader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceHeader {
    /// `Name` text.
    pub name: Vec<u8>,
    /// `Type`.
    pub rtype: u16,
    /// `Class`.
    pub class: u16,
    /// `TTL`.
    pub ttl: u32,
    /// `Length`.
    pub length: u16,
}

impl ResourceHeader {
    /// `ExtendedRCode`.
    pub fn extended_rcode(&self, rcode: u16) -> u16 {
        if self.ttl & 0x00ff_0000 == 0 {
            ((self.ttl >> 24 << 4) as u16) | rcode
        } else {
            rcode
        }
    }
}

const NON_ENCODED_NAME_MAX: usize = 254;

/// `NewRequest`'s message: header (ID, RD, AD), the question, and the EDNS(0) OPT record
/// (`maxDNSPacketSize` 1232) unless `GODEBUG=netedns0=0`. Returns the UDP message; `None`
/// when the name does not pack (`errCannotMarshalDNSMessage`).
pub fn build_query(id: u16, name: &str, qtype: u16, ad: bool, edns0: bool) -> Option<Vec<u8>> {
    let mut m = Vec::with_capacity(64);
    m.extend_from_slice(&id.to_be_bytes());
    let mut bits: u16 = 1 << 8; // RD
    if ad {
        bits |= 1 << 5;
    }
    m.extend_from_slice(&bits.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&u16::from(edns0).to_be_bytes());
    pack_name(&mut m, name.as_bytes())?;
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&CLASS_INET.to_be_bytes());
    if edns0 {
        m.push(0); // root name
        m.extend_from_slice(&TYPE_OPT.to_be_bytes());
        m.extend_from_slice(&1232u16.to_be_bytes());
        m.extend_from_slice(&0u32.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
    }
    Some(m)
}

/// `Name.pack` without compression.
fn pack_name(m: &mut Vec<u8>, n: &[u8]) -> Option<()> {
    if n.len() > NON_ENCODED_NAME_MAX || n.last() != Some(&b'.') {
        return None;
    }
    if n == b"." {
        m.push(0);
        return Some(());
    }
    let mut begin = 0usize;
    for (i, &c) in n.iter().enumerate() {
        if c == b'.' {
            let l = i - begin;
            if l >= 64 || l == 0 {
                return None;
            }
            m.push(u8::try_from(l).ok()?);
            m.extend_from_slice(n.get(begin..i)?);
            begin = i + 1;
        }
    }
    m.push(0);
    Some(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Section {
    Questions = 1,
    Answers = 2,
    Authorities = 3,
    Additionals = 4,
    Done = 5,
}

impl Section {
    fn next(self) -> Section {
        match self {
            Section::Questions => Section::Answers,
            Section::Answers => Section::Authorities,
            Section::Authorities => Section::Additionals,
            Section::Additionals | Section::Done => Section::Done,
        }
    }
}

/// `dnsmessage.Parser` (copyable to keep a parsing state).
#[derive(Debug, Clone)]
pub struct Parser<'a> {
    msg: &'a [u8],
    counts: [u16; 4],
    header: Header,
    section: Section,
    off: usize,
    index: usize,
    res_header_valid: bool,
    res_header_offset: usize,
    res_header_type: u16,
    res_header_length: u16,
}

fn u16_at(msg: &[u8], off: usize) -> Result<(u16, usize), PErr> {
    match (msg.get(off), msg.get(off + 1)) {
        (Some(&a), Some(&b)) => Ok((u16::from(a) << 8 | u16::from(b), off + 2)),
        _ => Err(PErr::Bad),
    }
}

fn u32_at(msg: &[u8], off: usize) -> Result<(u32, usize), PErr> {
    let (a, off) = u16_at(msg, off)?;
    let (b, off) = u16_at(msg, off)?;
    Ok((u32::from(a) << 16 | u32::from(b), off))
}

/// `Name.unpack`: the name text and the offset after it.
fn unpack_name(msg: &[u8], off: usize) -> Result<(Vec<u8>, usize), PErr> {
    let mut curr = off;
    let mut new_off = off;
    let mut ptr = 0;
    let mut name: Vec<u8> = Vec::new();
    loop {
        let c = usize::from(*msg.get(curr).ok_or(PErr::Bad)?);
        curr += 1;
        match c & 0xC0 {
            0x00 => {
                if c == 0 {
                    break;
                }
                let end = curr + c;
                let seg = msg.get(curr..end).ok_or(PErr::Bad)?;
                if seg.contains(&b'.') {
                    return Err(PErr::Bad);
                }
                if name.len() + seg.len() >= NON_ENCODED_NAME_MAX {
                    return Err(PErr::Bad);
                }
                name.extend_from_slice(seg);
                name.push(b'.');
                curr = end;
            }
            0xC0 => {
                let c1 = usize::from(*msg.get(curr).ok_or(PErr::Bad)?);
                curr += 1;
                if ptr == 0 {
                    new_off = curr;
                }
                ptr += 1;
                if ptr > 10 {
                    return Err(PErr::Bad);
                }
                curr = (c ^ 0xC0) << 8 | c1;
            }
            _ => return Err(PErr::Bad),
        }
    }
    if name.is_empty() {
        name.push(b'.');
    }
    if ptr == 0 {
        new_off = curr;
    }
    Ok((name, new_off))
}

/// `skipName`.
fn skip_name(msg: &[u8], off: usize) -> Result<usize, PErr> {
    let mut new_off = off;
    loop {
        let c = usize::from(*msg.get(new_off).ok_or(PErr::Bad)?);
        new_off += 1;
        match c & 0xC0 {
            0x00 => {
                if c == 0 {
                    break;
                }
                new_off += c;
                if new_off > msg.len() {
                    return Err(PErr::Bad);
                }
            }
            0xC0 => {
                new_off += 1;
                break;
            }
            _ => return Err(PErr::Bad),
        }
    }
    Ok(new_off)
}

fn unpack_resource_header(msg: &[u8], off: usize) -> Result<(ResourceHeader, usize), PErr> {
    let (name, off) = unpack_name(msg, off)?;
    let (rtype, off) = u16_at(msg, off)?;
    let (class, off) = u16_at(msg, off)?;
    let (ttl, off) = u32_at(msg, off)?;
    let (length, off) = u16_at(msg, off)?;
    Ok((
        ResourceHeader {
            name,
            rtype,
            class,
            ttl,
            length,
        },
        off,
    ))
}

/// `skipResource`.
fn skip_resource(msg: &[u8], off: usize) -> Result<usize, PErr> {
    let off = skip_name(msg, off)?;
    let (_, off) = u16_at(msg, off)?;
    let (_, off) = u16_at(msg, off)?;
    let (_, off) = u32_at(msg, off)?;
    let (length, off) = u16_at(msg, off)?;
    let new_off = off + usize::from(length);
    if new_off > msg.len() {
        return Err(PErr::Bad);
    }
    Ok(new_off)
}

impl<'a> Parser<'a> {
    /// `Parser.Start`.
    pub fn start(msg: &'a [u8]) -> Result<(Parser<'a>, Header), PErr> {
        let mut w = [0u16; 6];
        let mut off = 0;
        for v in &mut w {
            let (x, o) = u16_at(msg, off)?;
            *v = x;
            off = o;
        }
        let [id, bits, qd, an, ns, ar] = w;
        let header = Header {
            id,
            response: bits & (1 << 15) != 0,
            authoritative: bits & (1 << 10) != 0,
            truncated: bits & (1 << 9) != 0,
            recursion_available: bits & (1 << 7) != 0,
            rcode: bits & 0xF,
        };
        Ok((
            Parser {
                msg,
                counts: [qd, an, ns, ar],
                header,
                section: Section::Questions,
                off,
                index: 0,
                res_header_valid: false,
                res_header_offset: 0,
                res_header_type: 0,
                res_header_length: 0,
            },
            header,
        ))
    }

    fn count(&self, sec: Section) -> usize {
        let i = match sec {
            Section::Questions => 0,
            Section::Answers => 1,
            Section::Authorities => 2,
            Section::Additionals => 3,
            Section::Done => return 0,
        };
        usize::from(self.counts.get(i).copied().unwrap_or(0))
    }

    fn check_advance(&mut self, sec: Section) -> Result<(), PErr> {
        if self.section < sec {
            return Err(PErr::NotStarted);
        }
        if self.section > sec {
            return Err(PErr::SectionDone);
        }
        self.res_header_valid = false;
        if self.index == self.count(sec) {
            self.index = 0;
            self.section = self.section.next();
            return Err(PErr::SectionDone);
        }
        Ok(())
    }

    /// `Parser.Question`.
    pub fn question(&mut self) -> Result<Question, PErr> {
        self.check_advance(Section::Questions)?;
        let (name, off) = unpack_name(self.msg, self.off)?;
        let (qtype, off) = u16_at(self.msg, off)?;
        let (class, off) = u16_at(self.msg, off)?;
        self.off = off;
        self.index += 1;
        Ok(Question { name, qtype, class })
    }

    /// `Parser.SkipQuestion`.
    pub fn skip_question(&mut self) -> Result<(), PErr> {
        self.check_advance(Section::Questions)?;
        let off = skip_name(self.msg, self.off)?;
        let (_, off) = u16_at(self.msg, off)?;
        let (_, off) = u16_at(self.msg, off)?;
        self.off = off;
        self.index += 1;
        Ok(())
    }

    fn resource_header(&mut self, sec: Section) -> Result<ResourceHeader, PErr> {
        if self.res_header_valid {
            self.off = self.res_header_offset;
        }
        self.check_advance(sec)?;
        let (h, off) = unpack_resource_header(self.msg, self.off)?;
        self.res_header_valid = true;
        self.res_header_offset = self.off;
        self.res_header_type = h.rtype;
        self.res_header_length = h.length;
        self.off = off;
        Ok(h)
    }

    fn skip_resource(&mut self, sec: Section) -> Result<(), PErr> {
        if self.res_header_valid && self.section == sec {
            let new_off = self.off + usize::from(self.res_header_length);
            if new_off > self.msg.len() {
                return Err(PErr::Bad);
            }
            self.off = new_off;
            self.res_header_valid = false;
            self.index += 1;
            return Ok(());
        }
        self.check_advance(sec)?;
        self.off = skip_resource(self.msg, self.off)?;
        self.index += 1;
        Ok(())
    }

    fn skip_all(&mut self, sec: Section) -> Result<(), PErr> {
        loop {
            match self.skip_resource(sec) {
                Err(PErr::SectionDone) => return Ok(()),
                Err(e) => return Err(e),
                Ok(()) => {}
            }
        }
    }

    /// `Parser.AnswerHeader`.
    pub fn answer_header(&mut self) -> Result<ResourceHeader, PErr> {
        self.resource_header(Section::Answers)
    }

    /// `Parser.SkipAnswer`.
    pub fn skip_answer(&mut self) -> Result<(), PErr> {
        self.skip_resource(Section::Answers)
    }

    /// `Parser.SkipAllAnswers`.
    pub fn skip_all_answers(&mut self) -> Result<(), PErr> {
        self.skip_all(Section::Answers)
    }

    /// `Parser.SkipAllAuthorities`.
    pub fn skip_all_authorities(&mut self) -> Result<(), PErr> {
        self.skip_all(Section::Authorities)
    }

    /// `Parser.AdditionalHeader`.
    pub fn additional_header(&mut self) -> Result<ResourceHeader, PErr> {
        self.resource_header(Section::Additionals)
    }

    /// `Parser.SkipAdditional`.
    pub fn skip_additional(&mut self) -> Result<(), PErr> {
        self.skip_resource(Section::Additionals)
    }

    /// The header given by [`Parser::start`].
    pub fn header(&self) -> Header {
        self.header
    }

    fn body(&mut self, rtype: u16, n: usize) -> Result<&'a [u8], PErr> {
        if !self.res_header_valid || self.res_header_type != rtype {
            return Err(PErr::NotStarted);
        }
        let b = self.msg.get(self.off..self.off + n).ok_or(PErr::Bad)?;
        self.off += usize::from(self.res_header_length);
        self.res_header_valid = false;
        self.index += 1;
        Ok(b)
    }

    /// `Parser.AResource`.
    pub fn a_resource(&mut self) -> Result<[u8; 4], PErr> {
        let b = self.body(TYPE_A, 4)?;
        <[u8; 4]>::try_from(b).map_err(|_| PErr::Bad)
    }

    /// `Parser.AAAAResource`.
    pub fn aaaa_resource(&mut self) -> Result<[u8; 16], PErr> {
        let b = self.body(TYPE_AAAA, 16)?;
        <[u8; 16]>::try_from(b).map_err(|_| PErr::Bad)
    }

    /// `Parser.CNAMEResource` (the target name is only validated).
    pub fn cname_resource(&mut self) -> Result<Vec<u8>, PErr> {
        if !self.res_header_valid || self.res_header_type != TYPE_CNAME {
            return Err(PErr::NotStarted);
        }
        let (name, _) = unpack_name(self.msg, self.off)?;
        self.off += usize::from(self.res_header_length);
        self.res_header_valid = false;
        self.index += 1;
        Ok(name)
    }
}

/// `dnsmessage.SRVResource` (the target as `Name.String()`, with the trailing dot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    /// `Priority`.
    pub priority: u16,
    /// `Weight`.
    pub weight: u16,
    /// `Port`.
    pub port: u16,
    /// `Target`.
    pub target: Vec<u8>,
}

/// `unpackText`: one character-string and the offset after it.
fn unpack_text(msg: &[u8], off: usize) -> Result<(&[u8], usize), PErr> {
    let l = usize::from(*msg.get(off).ok_or(PErr::Bad)?);
    let start = off + 1;
    let end = start + l;
    let t = msg.get(start..end).ok_or(PErr::Bad)?;
    Ok((t, end))
}

impl Parser<'_> {
    /// `Parser.SRVResource`.
    pub fn srv_resource(&mut self) -> Result<Srv, PErr> {
        if !self.res_header_valid || self.res_header_type != TYPE_SRV {
            return Err(PErr::NotStarted);
        }
        let (priority, off) = u16_at(self.msg, self.off)?;
        let (weight, off) = u16_at(self.msg, off)?;
        let (port, off) = u16_at(self.msg, off)?;
        let (target, _) = unpack_name(self.msg, off)?;
        self.off += usize::from(self.res_header_length);
        self.res_header_valid = false;
        self.index += 1;
        Ok(Srv {
            priority,
            weight,
            port,
            target,
        })
    }

    /// `Parser.TXTResource`: the record's character-strings.
    pub fn txt_resource(&mut self) -> Result<Vec<Vec<u8>>, PErr> {
        if !self.res_header_valid || self.res_header_type != TYPE_TXT {
            return Err(PErr::NotStarted);
        }
        let length = usize::from(self.res_header_length);
        let mut txts = Vec::with_capacity(1);
        let mut off = self.off;
        let mut n = 0usize;
        while n < length {
            let (t, next) = unpack_text(self.msg, off)?;
            // errCalcLen: the strings overrun the record's length.
            if length - n < t.len() + 1 {
                return Err(PErr::Bad);
            }
            n += t.len() + 1;
            txts.push(t.to_vec());
            off = next;
        }
        self.off += length;
        self.res_header_valid = false;
        self.index += 1;
        Ok(txts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv_and_txt() {
        // Header (1 question, 2 answers), question, SRV answer, TXT answer (two strings).
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend_from_slice(b"\x01a\x02db\x00");
        m.extend_from_slice(&[0, 33, 0, 1]);
        m.extend_from_slice(&[0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 0, 60, 0, 12]);
        m.extend_from_slice(&[0, 1, 0, 2, 0x69, 0x89]);
        m.extend_from_slice(b"\x01h\xc0\x0e");
        m.extend_from_slice(&[0, 0]); // padding counted in the record length
        m.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 6]);
        m.extend_from_slice(b"\x02ab\x02cd");
        let parsed = Parser::start(&m);
        assert!(parsed.is_ok());
        let Ok((mut p, _)) = parsed else {
            return;
        };
        assert!(p.question().is_ok());
        assert_eq!(p.skip_question(), Err(PErr::SectionDone));
        assert_eq!(p.answer_header().map(|h| h.rtype), Ok(TYPE_SRV));
        assert_eq!(
            p.srv_resource(),
            Ok(Srv {
                priority: 1,
                weight: 2,
                port: 27017,
                target: b"h.db.".to_vec()
            })
        );
        assert_eq!(p.answer_header().map(|h| h.rtype), Ok(TYPE_TXT));
        assert_eq!(p.txt_resource(), Ok(vec![b"ab".to_vec(), b"cd".to_vec()]));
        assert_eq!(p.answer_header(), Err(PErr::SectionDone));
    }

    #[test]
    fn query_bytes() {
        // Go 1.27.3 newRequest(Question{"hostname.", A, INET}, false) with ID 0x1234.
        let q = build_query(0x1234, "hostname.", TYPE_A, false, true).unwrap_or_default();
        let want: Vec<u8> = [
            &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1][..],
            &[8],
            b"hostname",
            &[0, 0, 1, 0, 1],
            &[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0],
        ]
        .concat();
        assert_eq!(q, want);
        assert_eq!(build_query(1, "a..b.", TYPE_A, false, true), None);
    }

    #[test]
    fn parse_nxdomain() {
        // What 203.0.113.53 answers for `hostname.` A (captured).
        let mut m = vec![0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0, 8];
        m.extend_from_slice(b"hostname");
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        let parsed = Parser::start(&m);
        assert!(parsed.is_ok());
        let Ok((mut p, h)) = parsed else {
            return;
        };
        assert_eq!(
            (h.response, h.rcode, h.recursion_available),
            (true, 3, true)
        );
        assert_eq!(p.question().map(|q| q.name), Ok(b"hostname.".to_vec()));
        assert_eq!(p.skip_question(), Err(PErr::SectionDone));
        assert_eq!(p.answer_header(), Err(PErr::SectionDone));
    }
}
