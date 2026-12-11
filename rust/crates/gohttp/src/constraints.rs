//! Go 1.27.3's X.509 name constraints: `parseNameConstraintsExtension` (`parser.go`), the
//! SAN e-mail and URI values the check reads, and `checkChainConstraints`
//! (`constraints.go`: sorted and pruned constraint sets searched by binary search, so the
//! constraint named in an error is the one Go names).

use crate::url::goquote::go_quote;
use crate::x509::{Certificate, Der, TAG_SEQUENCE};

/// An IP constraint: network address (masked) and mask, both 4 or 16 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpNet {
    pub ip: Vec<u8>,
    pub mask: Vec<u8>,
}

impl IpNet {
    fn contains(&self, ip: &[u8]) -> bool {
        ip.len() == self.ip.len()
            && ip
                .iter()
                .zip(&self.ip)
                .zip(&self.mask)
                .all(|((a, n), m)| a & m == n & m)
    }

    /// `IPNet.String()`: `ip/prefix` (the masks here are canonical).
    fn go_string(&self) -> String {
        let ip = if self.ip.len() == 4 {
            let a: [u8; 4] = self.ip.as_slice().try_into().unwrap_or([0; 4]);
            gonet::ip::Ip::V4(a).go_string()
        } else {
            let a: [u8; 16] = self.ip.as_slice().try_into().unwrap_or([0; 16]);
            gonet::ip::Ip::from16(a).go_string()
        };
        let ones: u32 = self.mask.iter().map(|b| b.count_ones()).sum();
        format!("{ip}/{ones}")
    }
}

/// The permitted or excluded subtrees of one kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subtrees {
    pub dns: Vec<String>,
    pub ips: Vec<IpNet>,
    pub emails: Vec<String>,
    pub uri_domains: Vec<String>,
}

/// A parsed NameConstraints extension.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameConstraints {
    pub permitted: Subtrees,
    pub excluded: Subtrees,
}

/// `isIA5String`.
fn is_ia5(b: &[u8]) -> bool {
    b.is_ascii()
}

/// `domainNameValid(s, constraint)`.
pub(crate) fn domain_name_valid(s: &str, constraint: bool) -> bool {
    if s.is_empty() {
        return true;
    }
    let b = s.as_bytes();
    if b.last() == Some(&b'.') {
        return false;
    }
    let b = if constraint && b.first() == Some(&b'.') {
        b.get(1..).unwrap_or_default()
    } else {
        b
    };
    let mut last_dot: isize = -1;
    for i in 0..=b.len() {
        if let Some(&c) = b.get(i)
            && !(33..=126).contains(&c)
        {
            return false;
        }
        if i == b.len() || b.get(i) == Some(&b'.') {
            let label_len = i as isize - (last_dot + 1);
            if label_len == 0 {
                return false;
            }
            last_dot = i as isize;
        }
    }
    true
}

/// `rfc2821Mailbox`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mailbox {
    pub local: String,
    pub domain: String,
}

impl Mailbox {
    fn go_string(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }
}

/// `parseRFC2821Mailbox`.
pub(crate) fn parse_mailbox(input: &str) -> Option<Mailbox> {
    let mut s = input.as_bytes();
    if s.is_empty() {
        return None;
    }
    let mut local: Vec<u8> = Vec::new();
    if s.first() == Some(&b'"') {
        s = s.get(1..)?;
        loop {
            let (&c, rest) = s.split_first()?;
            s = rest;
            match c {
                b'"' => break,
                b'\\' => {
                    let (&n, rest) = s.split_first()?;
                    if n == 11 || n == 12 || (1..=9).contains(&n) || (14..=127).contains(&n) {
                        local.push(n);
                        s = rest;
                    } else {
                        return None;
                    }
                }
                11 | 12 | 32 | 33 | 127 | 1..=8 | 14..=31 | 35..=91 | 93..=126 => local.push(c),
                _ => return None,
            }
        }
    } else {
        while let Some(&c) = s.first() {
            let atext = |c: u8| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'/'
                            | b'='
                            | b'?'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'{'
                            | b'|'
                            | b'}'
                            | b'~'
                            | b'.'
                    )
            };
            if c == b'\\' {
                s = s.get(1..)?;
                let &n = s.first()?;
                local.push(n);
                s = s.get(1..)?;
            } else if atext(c) {
                local.push(c);
                s = s.get(1..)?;
            } else {
                break;
            }
        }
        if local.is_empty()
            || local.first() == Some(&b'.')
            || local.last() == Some(&b'.')
            || local.windows(2).any(|w| w == b"..")
        {
            return None;
        }
    }
    if s.first() != Some(&b'@') {
        return None;
    }
    let domain = std::str::from_utf8(s.get(1..)?).ok()?;
    if !domain_name_valid(domain, false) || domain.contains('@') {
        return None;
    }
    Some(Mailbox {
        local: String::from_utf8_lossy(&local).into_owned(),
        domain: domain.to_string(),
    })
}

/// `isValidIPMask`.
fn valid_mask(mask: &[u8]) -> bool {
    let mut seen_zero = false;
    for &b in mask {
        if seen_zero {
            if b != 0 {
                return false;
            }
            continue;
        }
        match b {
            0x00 | 0x80 | 0xc0 | 0xe0 | 0xf0 | 0xf8 | 0xfc | 0xfe => seen_zero = true,
            0xff => {}
            _ => return false,
        }
    }
    true
}

/// `parseNameConstraintsExtension`: the constraints and whether a subtree of a kind Go
/// does not handle was present (`None`: Go's parser rejects the certificate).
pub(crate) fn parse_name_constraints(value: &[u8]) -> Option<(NameConstraints, bool)> {
    let mut outer = Der::new(value);
    let top = outer.expect(TAG_SEQUENCE)?;
    if !outer.is_empty() {
        return None;
    }
    let mut t = Der::new(top.content);
    let permitted = if t.peek_tag() == Some(0xa0) {
        Some(t.read()?.content)
    } else {
        None
    };
    let excluded = if t.peek_tag() == Some(0xa1) {
        Some(t.read()?.content)
    } else {
        None
    };
    if !t.is_empty() {
        return None;
    }
    let (p, e) = (permitted.unwrap_or_default(), excluded.unwrap_or_default());
    if p.is_empty() && e.is_empty() {
        return None;
    }
    let mut unhandled = false;
    let mut values = |subtrees: &[u8]| -> Option<Subtrees> {
        let mut out = Subtrees::default();
        let mut s = Der::new(subtrees);
        while !s.is_empty() {
            let seq = s.expect(TAG_SEQUENCE)?;
            let v = Der::new(seq.content).read()?;
            let c = v.content;
            match v.tag {
                0x82 => {
                    let d = std::str::from_utf8(c).ok().filter(|_| is_ia5(c))?;
                    if !domain_name_valid(d, true) {
                        return None;
                    }
                    out.dns.push(d.to_string());
                }
                0x87 => {
                    let (ip, mask) = match c.len() {
                        8 => c.split_at(4),
                        32 => c.split_at(16),
                        _ => return None,
                    };
                    if !valid_mask(mask) {
                        return None;
                    }
                    let mapped = ip.len() == 16
                        && ip.get(..10).is_some_and(|z| z.iter().all(|&b| b == 0))
                        && ip.get(10..12) == Some(&[0xff, 0xff]);
                    if mapped {
                        return None;
                    }
                    out.ips.push(IpNet {
                        ip: ip.to_vec(),
                        mask: mask.to_vec(),
                    });
                }
                0x81 => {
                    let d = std::str::from_utf8(c).ok().filter(|_| is_ia5(c))?;
                    let ok = if d.contains('@') {
                        parse_mailbox(d).is_some()
                    } else {
                        domain_name_valid(d, true)
                    };
                    if !ok {
                        return None;
                    }
                    out.emails.push(d.to_string());
                }
                0x86 => {
                    let d = std::str::from_utf8(c).ok().filter(|_| is_ia5(c))?;
                    // `net.ParseIP(domain) != nil`: an IP is not a URI domain.
                    let ip = gonet::ip::parse_addr(d).is_some_and(|(_, z)| z.is_empty());
                    if ip || !domain_name_valid(d, true) {
                        return None;
                    }
                    out.uri_domains.push(d.to_string());
                }
                _ => unhandled = true,
            }
        }
        Some(out)
    };
    let permitted = values(p)?;
    let excluded = values(e)?;
    Some((
        NameConstraints {
            permitted,
            excluded,
        },
        unhandled,
    ))
}

/// The SAN's rfc822Name and URI values: (e-mail addresses, URIs as (host, `String()`)).
pub(crate) fn san_emails_and_uris(san: &[u8]) -> (Vec<String>, Vec<(String, String)>) {
    let mut emails = Vec::new();
    let mut uris = Vec::new();
    let Some(seq) = Der::new(san).expect(TAG_SEQUENCE) else {
        return (emails, uris);
    };
    let mut s = Der::new(seq.content);
    while let Some(n) = s.read() {
        let text = String::from_utf8_lossy(n.content).into_owned();
        match n.tag {
            0x81 => emails.push(text),
            0x86 => {
                if let Ok(u) = crate::url::parse(&text) {
                    uris.push((u.host.clone(), u.string()));
                }
            }
            _ => {}
        }
    }
    (emails, uris)
}

// --- constraints.go ---

/// `dnsHasSuffix(a, b)`: whether constraint `a` matches name `b`.
fn dns_has_suffix(a: &[u8], b: &[u8]) -> bool {
    let (la, lb) = (a.len(), b.len());
    if la > lb {
        return false;
    }
    let offset = lb - la;
    for i in (0..la).rev() {
        let (mut ar, mut br) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i + offset).copied().unwrap_or(0),
        );
        if ar == br {
            continue;
        }
        if br < ar {
            std::mem::swap(&mut ar, &mut br);
        }
        if ar.is_ascii_uppercase() && br == ar + (b'a' - b'A') {
            continue;
        }
        return false;
    }
    if a.first() != Some(&b'.') && lb > la && b.get(lb - la - 1) != Some(&b'.') {
        return false;
    }
    true
}

fn dns_cmp_byte(c: u8) -> u8 {
    if c == b'.' { 0 } else { c.to_ascii_lowercase() }
}

/// `dnsCompare`: compares from the end, case-insensitively, `.` lowest.
fn dns_compare(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let (mut ia, mut ib) = (a.len() as isize - 1, b.len() as isize - 1);
    while ia >= 0 && ib >= 0 {
        let x = dns_cmp_byte(a.get(ia as usize).copied().unwrap_or(0));
        let y = dns_cmp_byte(b.get(ib as usize).copied().unwrap_or(0));
        if x == y {
            ia -= 1;
            ib -= 1;
            continue;
        }
        return x.cmp(&y);
    }
    ia.cmp(&ib)
}

/// `nameConstraintsSet.sortAndPrune`.
fn sort_and_prune<T>(
    set: &mut Vec<T>,
    cmp: impl Fn(&T, &T) -> std::cmp::Ordering,
    subset: impl Fn(&T, &T) -> bool,
) {
    if set.len() < 2 {
        return;
    }
    gonet::gosort::sort_func(set, &|a: &T, b: &T| cmp(a, b) == std::cmp::Ordering::Less);
    let mut w = 1;
    for r in 1..set.len() {
        let keep = match (set.get(w - 1), set.get(r)) {
            (Some(p), Some(x)) => !subset(p, x),
            _ => false,
        };
        if keep {
            set.swap(w, r);
            w += 1;
        }
    }
    set.truncate(w);
}

/// `nameConstraintsSet.search`.
fn search<'a, T, V: ?Sized>(
    set: &'a [T],
    s: &V,
    cmp: impl Fn(&T, &V) -> std::cmp::Ordering,
    matches: impl Fn(&T, &V) -> bool,
) -> Option<&'a T> {
    if set.is_empty() {
        return None;
    }
    let i = set.partition_point(|c| cmp(c, s) == std::cmp::Ordering::Less);
    if let Some(c) = set.get(i)
        && cmp(c, s) == std::cmp::Ordering::Equal
    {
        return Some(c);
    }
    let c = if i == 0 {
        set.first()?
    } else {
        set.get(i - 1)?
    };
    matches(c, s).then_some(c)
}

/// `dnsConstraints`.
struct DnsSet {
    all: bool,
    permitted: bool,
    set: Vec<String>,
    parents: std::collections::HashMap<String, String>,
}

fn trim_first_label(s: &str) -> &str {
    s.find('.').map_or("", |i| s.get(i..).unwrap_or_default())
}

impl DnsSet {
    fn new(l: &[String], permitted: bool) -> Option<DnsSet> {
        if l.is_empty() {
            return None;
        }
        if l.iter().any(String::is_empty) {
            return Some(DnsSet {
                all: true,
                permitted,
                set: Vec::new(),
                parents: Default::default(),
            });
        }
        let mut set = l.to_vec();
        sort_and_prune(
            &mut set,
            |a, b| dns_compare(a.as_bytes(), b.as_bytes()),
            |a, b| dns_has_suffix(a.as_bytes(), b.as_bytes()),
        );
        let mut parents = std::collections::HashMap::new();
        if !permitted {
            for name in &set {
                let name = name.to_ascii_lowercase();
                let trimmed = trim_first_label(&name).to_string();
                if !trimmed.is_empty() {
                    parents.insert(trimmed, name);
                }
            }
        }
        Some(DnsSet {
            all: false,
            permitted,
            set,
            parents,
        })
    }

    fn query(&self, s: &str) -> Option<String> {
        if self.all {
            return Some(String::new());
        }
        if let Some(c) = search(
            &self.set,
            s,
            |c: &String, s: &str| dns_compare(c.as_bytes(), s.as_bytes()),
            |c: &String, s: &str| dns_has_suffix(c.as_bytes(), s.as_bytes()),
        ) {
            return Some(c.clone());
        }
        if !self.permitted && s.starts_with('*') {
            let s = s.to_ascii_lowercase();
            if let Some(c) = self.parents.get(trim_first_label(&s)) {
                return Some(c.clone());
            }
        }
        None
    }
}

/// `emailConstraints`.
struct EmailSet {
    dns: Option<DnsSet>,
    full: std::collections::HashSet<Mailbox>,
}

impl EmailSet {
    fn new(l: &[String], permitted: bool) -> Option<EmailSet> {
        if l.is_empty() {
            return None;
        }
        let mut full = std::collections::HashSet::new();
        let mut domains = Vec::new();
        for c in l {
            if !c.contains('@') {
                domains.push(c.clone());
                continue;
            }
            if let Some(mut m) = parse_mailbox(c) {
                m.domain = m.domain.to_ascii_lowercase();
                full.insert(m);
            }
        }
        Some(EmailSet {
            dns: DnsSet::new(&domains, permitted),
            full,
        })
    }

    fn query(&self, m: &Mailbox) -> Option<String> {
        if self.full.contains(m) {
            return Some(m.go_string());
        }
        self.dns.as_ref()?.query(&m.domain)
    }
}

/// `ipConstraints`.
struct IpSet {
    v4: Vec<IpNet>,
    v6: Vec<IpNet>,
}

impl IpSet {
    fn new(l: &[IpNet]) -> Option<IpSet> {
        if l.is_empty() {
            return None;
        }
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for n in l {
            let masked: Vec<u8> = n.ip.iter().zip(&n.mask).map(|(a, m)| a & m).collect();
            let n = IpNet {
                ip: masked,
                mask: n.mask.clone(),
            };
            if n.ip.len() == 4 {
                v4.push(n)
            } else {
                v6.push(n)
            }
        }
        let cmp = |a: &IpNet, b: &IpNet| a.ip.cmp(&b.ip).then_with(|| a.mask.cmp(&b.mask));
        let subset = |a: &IpNet, b: &IpNet| {
            let broadcast: Vec<u8> = b.ip.iter().zip(&b.mask).map(|(x, m)| x | !m).collect();
            a.contains(&b.ip) && a.contains(&broadcast)
        };
        sort_and_prune(&mut v4, cmp, subset);
        sort_and_prune(&mut v6, cmp, subset);
        Some(IpSet { v4, v6 })
    }

    fn query(&self, ip: &[u8]) -> Option<String> {
        let set = if ip.len() == 4 { &self.v4 } else { &self.v6 };
        search(
            set,
            ip,
            |c: &IpNet, t: &[u8]| c.ip.as_slice().cmp(t),
            |c: &IpNet, t: &[u8]| c.contains(t),
        )
        .map(IpNet::go_string)
    }
}

/// One certificate's constraints (`chainConstraints`).
struct ChainConstraints {
    ip: (Option<IpSet>, Option<IpSet>),
    dns: (Option<DnsSet>, Option<DnsSet>),
    uri: (Option<DnsSet>, Option<DnsSet>),
    email: (Option<EmailSet>, Option<EmailSet>),
    index: usize,
}

/// `checkConstraints`: `kind "<name>" is not permitted ...` / `... is excluded by ...`.
fn check(
    kind: &str,
    permitted: Option<Option<String>>,
    excluded: Option<Option<String>>,
    shown: &str,
) -> std::result::Result<(), String> {
    let q = |s: &str| go_quote(s).unwrap_or_default();
    if let Some(None) = permitted {
        return Err(format!(
            "{kind} {} is not permitted by any constraint",
            q(shown)
        ));
    }
    if let Some(Some(c)) = excluded {
        return Err(format!(
            "{kind} {} is excluded by constraint {}",
            q(shown),
            q(&c)
        ));
    }
    Ok(())
}

impl ChainConstraints {
    fn new(nc: &NameConstraints, index: usize) -> ChainConstraints {
        let (p, e) = (&nc.permitted, &nc.excluded);
        ChainConstraints {
            ip: (IpSet::new(&p.ips), IpSet::new(&e.ips)),
            dns: (DnsSet::new(&p.dns, true), DnsSet::new(&e.dns, false)),
            uri: (
                DnsSet::new(&p.uri_domains, true),
                DnsSet::new(&e.uri_domains, false),
            ),
            email: (
                EmailSet::new(&p.emails, true),
                EmailSet::new(&e.emails, false),
            ),
            index,
        }
    }

    fn check(
        &self,
        dns: &[String],
        uris: &[(String, String)],
        emails: &[Mailbox],
        ips: &[Vec<u8>],
    ) -> std::result::Result<(), String> {
        for ip in ips {
            let shown = if ip.len() == 4 {
                gonet::ip::Ip::V4(ip.as_slice().try_into().unwrap_or([0; 4])).go_string()
            } else {
                gonet::ip::Ip::from16(ip.as_slice().try_into().unwrap_or([0; 16])).go_string()
            };
            check(
                "IP address",
                self.ip.0.as_ref().map(|s| s.query(ip)),
                self.ip.1.as_ref().map(|s| s.query(ip)),
                &shown,
            )?;
        }
        for d in dns {
            if !domain_name_valid(d, false) {
                return Err(format!(
                    "x509: cannot parse dnsName {}",
                    go_quote(d).unwrap_or_default()
                ));
            }
            check(
                "DNS name",
                self.dns.0.as_ref().map(|s| s.query(d)),
                self.dns.1.as_ref().map(|s| s.query(d)),
                d,
            )?;
        }
        for (domain, shown) in uris {
            if !domain_name_valid(domain, false) {
                return Err(format!(
                    "x509: internal error: URI SAN {} failed to parse",
                    go_quote(shown).unwrap_or_default()
                ));
            }
            check(
                "URI",
                self.uri.0.as_ref().map(|s| s.query(domain)),
                self.uri.1.as_ref().map(|s| s.query(domain)),
                shown,
            )?;
        }
        for m in emails {
            if !domain_name_valid(&m.domain, false) {
                return Err(format!(
                    "x509: cannot parse rfc822Name {}",
                    go_quote(&m.go_string()).unwrap_or_default()
                ));
            }
            check(
                "email address",
                self.email.0.as_ref().map(|s| s.query(m)),
                self.email.1.as_ref().map(|s| s.query(m)),
                &m.go_string(),
            )?;
        }
        Ok(())
    }
}

/// `checkChainConstraints(chain)`: `Err` holds the detail of Go's
/// `CANotAuthorizedForThisName` error.
pub(crate) fn check_chain_constraints(
    chain: &[std::sync::Arc<Certificate>],
) -> std::result::Result<(), String> {
    let all: Vec<ChainConstraints> = chain
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            c.name_constraints
                .as_ref()
                .map(|nc| ChainConstraints::new(nc, i))
        })
        .collect();
    if all.is_empty() {
        return Ok(());
    }
    let mut cur = 0usize;
    for (i, c) in chain.iter().enumerate() {
        if !c.has_san_extension() {
            continue;
        }
        while all.get(cur).is_some_and(|cc| cc.index <= i) {
            if cur + 1 >= all.len() {
                return Ok(());
            }
            cur += 1;
        }
        let (emails, uris) = san_emails_and_uris(c.san_ext.as_deref().unwrap_or_default());
        // parseURIs.
        let mut parsed_uris = Vec::new();
        for (host, shown) in uris {
            let mut host_l = host.to_ascii_lowercase();
            let q = |s: &str| go_quote(s).unwrap_or_default();
            if host_l.is_empty() {
                return Err(format!(
                    "URI with empty host ({}) cannot be matched against constraints",
                    q(&shown)
                ));
            }
            if host_l.contains(':') && !host_l.ends_with(']') {
                match gonet::dial::split_host_port(&host) {
                    Ok((h, _)) => host_l = h,
                    Err(e) => {
                        return Err(format!("cannot parse URI host {}: {e}", q(&host)));
                    }
                }
            }
            let is_ip = gonet::ip::parse_addr(&host_l).is_some()
                || (host_l.starts_with('[') && host_l.ends_with(']'));
            if is_ip {
                return Err(format!(
                    "URI with IP ({}) cannot be matched against constraints",
                    q(&shown)
                ));
            }
            parsed_uris.push((host_l, shown));
        }
        // parseMailboxes.
        let mut mailboxes = Vec::new();
        for e in &emails {
            let Some(mut m) = parse_mailbox(e) else {
                return Err(format!(
                    "cannot parse rfc822Name {}",
                    go_quote(e).unwrap_or_default()
                ));
            };
            m.domain = m.domain.to_ascii_lowercase();
            mailboxes.push(m);
        }
        let ips: Vec<Vec<u8>> = c
            .ip_addresses
            .iter()
            .map(|ip| match ip {
                gonet::ip::Ip::V4(a) => a.to_vec(),
                other => other.to16().to_vec(),
            })
            .collect();
        for cc in all.get(cur..).unwrap_or_default() {
            cc.check(&c.dns_names, &parsed_uris, &mailboxes, &ips)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_order_and_suffix() {
        assert!(dns_has_suffix(b"example.com", b"www.EXAMPLE.com"));
        assert!(dns_has_suffix(b".example.com", b"a.example.com"));
        assert!(!dns_has_suffix(b"example.com", b"badexample.com"));
        assert_eq!(dns_compare(b"a.com", b"b.com"), std::cmp::Ordering::Less);
        let d = DnsSet::new(&["example.com".into(), "www.example.com".into()], true);
        assert!(d.is_some());
        if let Some(d) = d {
            assert_eq!(d.set, vec!["example.com".to_string()]);
            assert_eq!(d.query("x.example.com"), Some("example.com".into()));
            assert_eq!(d.query("example.org"), None);
        }
    }

    #[test]
    fn mailboxes() {
        assert_eq!(
            parse_mailbox("\"a b\"@example.com"),
            Some(Mailbox {
                local: "a b".into(),
                domain: "example.com".into()
            })
        );
        assert_eq!(parse_mailbox("a..b@example.com"), None);
        assert_eq!(parse_mailbox("ab@example.com."), None);
    }
}
