//! glibc 2.39's `hosts` NSS modules as `getaddrinfo` calls them: `files`
//! (`files-hosts.c`), `dns` (`dns-host.c`), and modules `dlopen` cannot find.

use super::conf::Module;
use super::res::{Ans1, Answers, Res, T_A, T_AAAA, T_CNAME, errno, herr};
use super::text::{
    NameErr, binary_hnok, inet_pton4, inet_pton6, isspace, name_length_uncompressed, name_unpack,
    res_hnok, samebinaryname,
};
use crate::conf::FileState;
use crate::{Result, unsupported};

pub use super::conf::Status;

/// `AF_INET`.
pub const AF_INET: i32 = 2;
/// `AF_INET6`.
pub const AF_INET6: i32 = 10;
/// `AF_UNSPEC`.
pub const AF_UNSPEC: i32 = 0;

/// One `struct gaih_addrtuple`: family and address (4 or 16 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tuple {
    /// `AF_INET` or `AF_INET6`.
    pub family: i32,
    /// The address bytes (4 for `AF_INET`, 16 for `AF_INET6`).
    pub addr: Vec<u8>,
    /// `scopeid`.
    pub scopeid: u32,
}

/// What an NSS function call returns: status, the addresses, and `errno`/`h_errno` as it
/// left them (`None`: unchanged).
#[derive(Debug, Clone)]
pub struct Called {
    /// The status.
    pub status: Status,
    /// Addresses (on success).
    pub tuples: Vec<Tuple>,
    /// `*herrnop` / `h_errno` after the call.
    pub h_errno: Option<i32>,
    /// `errno` after the call.
    pub errno: Option<i32>,
}

impl Called {
    fn new(status: Status, h_errno: Option<i32>, errno: Option<i32>) -> Called {
        Called {
            status,
            tuples: Vec::new(),
            h_errno,
            errno,
        }
    }
}

/// `__nss_readline` + `parse_line` over `/etc/hosts`: the lines' (address field, names)
/// after glibc's whitespace and comment handling.
fn hosts_lines(data: &[u8]) -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut out = Vec::new();
    for raw in nss_lines(data) {
        // parse_line: cut at the first '#' or newline.
        let line = match raw.iter().position(|&b| b == b'#' || b == b'\n') {
            Some(i) => raw.get(..i).unwrap_or_default(),
            None => &raw,
        };
        // STRING_FIELD (addr, isspace, 1)
        let end = line.iter().position(|&b| isspace(b)).unwrap_or(line.len());
        let addr = line.get(..end).unwrap_or_default().to_vec();
        let mut rest = line.get(end..).unwrap_or_default();
        while rest.first().is_some_and(|&b| isspace(b)) {
            rest = rest.get(1..).unwrap_or_default();
        }
        // STRING_FIELD (h_name, isspace, 1), then the alias list.
        let names: Vec<Vec<u8>> = {
            let end = rest.iter().position(|&b| isspace(b)).unwrap_or(rest.len());
            let mut v = vec![rest.get(..end).unwrap_or_default().to_vec()];
            v.extend(
                rest.get(end..)
                    .unwrap_or_default()
                    .split(|&b| isspace(b))
                    .filter(|s| !s.is_empty())
                    .map(<[u8]>::to_vec),
            );
            v
        };
        out.push((addr, names));
    }
    out
}

/// `__nss_readline`: lines without leading whitespace, empty and `#` lines skipped, with
/// glibc's `memmove (buf, p, strlen (p))` that does not move the terminating NUL.
pub fn nss_lines(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let raw = rest.get(..end).unwrap_or_default();
        rest = rest.get(end..).unwrap_or_default();
        // fgets stops at NUL for C string purposes.
        let line = match raw.iter().position(|&b| b == 0) {
            Some(i) => raw.get(..i).unwrap_or_default(),
            None => raw,
        };
        let skip = line.iter().position(|&b| !isspace(b)).unwrap_or(line.len());
        let p = line.get(skip..).unwrap_or_default();
        if p.is_empty() || p.first() == Some(&b'#') {
            continue;
        }
        if skip == 0 {
            out.push(line.to_vec());
        } else {
            // memmove copies strlen(p) bytes; the old tail stays after them.
            let mut v = p.to_vec();
            v.extend_from_slice(line.get(p.len()..).unwrap_or_default());
            out.push(v);
        }
    }
    out
}

/// `_nss_files_gethostbyname4_r` (`af` `AF_UNSPEC`) or `_nss_files_gethostbyname3_r`.
pub fn files_hosts(hosts: &FileState, name: &[u8], af: i32, multi: bool) -> Result<Called> {
    let data = match hosts {
        FileState::Data(d) => d,
        FileState::NotExist => {
            let h = (af == AF_UNSPEC).then_some(herr::NO_DATA);
            return Ok(Called::new(Status::Unavail, h, Some(errno::ENOENT)));
        }
        FileState::Permission => {
            let h = (af == AF_UNSPEC).then_some(herr::NO_DATA);
            return Ok(Called::new(Status::Unavail, h, Some(13)));
        }
        FileState::Other(e) => return Err(unsupported(format!("/etc/hosts: {e}"))),
    };
    let mut tuples: Vec<Tuple> = Vec::new();
    for (addr, names) in hosts_lines(data) {
        let parsed: Option<(i32, Vec<u8>)> = if af == AF_UNSPEC {
            inet_pton4(&addr)
                .map(|a| (AF_INET, a.to_vec()))
                .or_else(|| inet_pton6(&addr).map(|a| (AF_INET6, a.to_vec())))
        } else if af == AF_INET {
            inet_pton4(&addr)
                .map(|a| (AF_INET, a.to_vec()))
                .or_else(|| {
                    inet_pton6(&addr).and_then(|a6| {
                        if a6.get(..12) == Some(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) {
                            Some((AF_INET, a6.get(12..).unwrap_or_default().to_vec()))
                        } else if a6 == std::net::Ipv6Addr::LOCALHOST.octets() {
                            Some((AF_INET, vec![127, 0, 0, 1]))
                        } else {
                            None
                        }
                    })
                })
        } else {
            inet_pton6(&addr).map(|a| (AF_INET6, a.to_vec()))
        };
        let Some((family, a)) = parsed else {
            continue;
        };
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            continue;
        }
        tuples.push(Tuple {
            family,
            addr: a,
            scopeid: 0,
        });
        if !multi {
            break;
        }
    }
    if tuples.is_empty() {
        return Ok(Called::new(
            Status::NotFound,
            Some(herr::HOST_NOT_FOUND),
            None,
        ));
    }
    let mut c = Called::new(Status::Success, Some(herr::NETDB_SUCCESS), None);
    if af == AF_UNSPEC {
        // gethostbyname4 leaves *herrnop alone on success.
        c.h_errno = None;
    }
    c.tuples = tuples;
    Ok(c)
}

/// The result of `__ns_rr_cursor_init`: the question's type, the raw question name and the
/// offset of the first record.
struct Cursor<'m> {
    msg: &'m [u8],
    qname: Vec<u8>,
    qtype: u16,
    pos: usize,
}

fn cursor_init(msg: &[u8]) -> Option<Cursor<'_>> {
    if msg.len() < 12 || msg.get(4) != Some(&0) || msg.get(5) != Some(&1) {
        return None;
    }
    let n = name_length_uncompressed(msg, 12)?;
    let p = 12 + n;
    if msg.len() - p < 4 {
        return None;
    }
    let qtype = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]);
    Some(Cursor {
        msg,
        qname: msg.get(12..p)?.to_vec(),
        qtype,
        pos: p + 4,
    })
}

struct Rr {
    rname: Vec<u8>,
    rtype: u16,
    rclass: u16,
    rdata_pos: usize,
    rdlength: usize,
}

impl Cursor<'_> {
    fn next(&mut self) -> Result<Option<Rr>> {
        let (rname, n) = match name_unpack(self.msg, self.pos) {
            Ok(x) => x,
            Err(NameErr::Bad) => return Ok(None),
            Err(NameErr::Undefined) => return Err(unsupported("DNS record name past the message")),
        };
        self.pos += n;
        if self.msg.len() - self.pos < 10 {
            return Ok(None);
        }
        let g = |o: usize| self.msg.get(self.pos + o).copied().unwrap_or(0);
        let rtype = u16::from_be_bytes([g(0), g(1)]);
        let rclass = u16::from_be_bytes([g(2), g(3)]);
        let rdlength = usize::from(u16::from_be_bytes([g(8), g(9)]));
        self.pos += 10;
        if self.msg.len() - self.pos < rdlength {
            return Ok(None);
        }
        let rr = Rr {
            rname,
            rtype,
            rclass,
            rdata_pos: self.pos,
            rdlength,
        };
        self.pos += rdlength;
        Ok(Some(rr))
    }
}

fn rdata_len(t: u16) -> Option<usize> {
    match t {
        T_A => Some(4),
        T_AAAA => Some(16),
        _ => None,
    }
}

/// `gaih_getanswer_slice`.
fn getanswer_slice(packet: &[u8], out: &mut Vec<Tuple>) -> Result<(Status, i32)> {
    let Some(mut c) = cursor_init(packet) else {
        return Ok((Status::Unavail, herr::NO_RECOVERY));
    };
    let qtype = c.qtype;
    let ancount = u16::from_be_bytes([
        packet.get(6).copied().unwrap_or(0),
        packet.get(7).copied().unwrap_or(0),
    ]);
    let mut expected = c.qname.clone();
    if ancount == 0 || !binary_hnok(&c.qname) {
        return Ok((Status::NotFound, herr::HOST_NOT_FOUND));
    }
    let mut have = false;
    for _ in 0..ancount {
        let Some(rr) = c.next()? else {
            return Ok((Status::Unavail, herr::NO_RECOVERY));
        };
        if rr.rtype == T_CNAME {
            match name_unpack(packet, rr.rdata_pos) {
                Ok((n, _)) => expected = n,
                Err(NameErr::Bad) => return Ok((Status::Unavail, herr::NO_RECOVERY)),
                Err(NameErr::Undefined) => {
                    return Err(unsupported("CNAME target past the message"));
                }
            }
        } else if rr.rtype == qtype
            && samebinaryname(&rr.rname, &expected)
            && Some(rr.rdlength) == rdata_len(qtype)
        {
            let addr = packet
                .get(rr.rdata_pos..rr.rdata_pos + rr.rdlength)
                .unwrap_or_default()
                .to_vec();
            out.push(Tuple {
                family: if rr.rdlength == 4 { AF_INET } else { AF_INET6 },
                addr,
                scopeid: 0,
            });
            have = true;
        }
    }
    Ok(if have {
        (Status::Success, herr::NETDB_SUCCESS)
    } else {
        (Status::NotFound, herr::HOST_NOT_FOUND)
    })
}

/// `getanswer_r` for one address type: status, `h_errno`, addresses.
fn getanswer_r(packet: &[u8], qtype: u16) -> Result<(Status, i32, Vec<Vec<u8>>)> {
    let Some(mut c) = cursor_init(packet) else {
        return Ok((Status::Unavail, herr::NO_RECOVERY, Vec::new()));
    };
    let rc = packet.get(3).map_or(0, |b| b & 0x0f);
    if rc == 3 || !binary_hnok(&c.qname) {
        return Ok((Status::NotFound, herr::HOST_NOT_FOUND, Vec::new()));
    }
    let ancount = u16::from_be_bytes([
        packet.get(6).copied().unwrap_or(0),
        packet.get(7).copied().unwrap_or(0),
    ]);
    let mut expected = c.qname.clone();
    let mut addrs = Vec::new();
    for _ in 0..ancount {
        let Some(rr) = c.next()? else {
            return Ok((Status::Unavail, herr::NO_RECOVERY, Vec::new()));
        };
        if rr.rclass != 1 {
            continue;
        }
        if rr.rtype == T_CNAME {
            match name_unpack(packet, rr.rdata_pos) {
                Ok((n, _)) => expected = n,
                Err(NameErr::Bad) => return Ok((Status::Unavail, herr::NO_RECOVERY, Vec::new())),
                Err(NameErr::Undefined) => {
                    return Err(unsupported("CNAME target past the message"));
                }
            }
        } else if rr.rtype == qtype
            && samebinaryname(&rr.rname, &expected)
            && Some(rr.rdlength) == rdata_len(qtype)
        {
            addrs.push(
                packet
                    .get(rr.rdata_pos..rr.rdata_pos + rr.rdlength)
                    .unwrap_or_default()
                    .to_vec(),
            );
        }
    }
    if addrs.is_empty() {
        return Ok((Status::TryAgain, herr::NO_RECOVERY, addrs));
    }
    Ok((Status::Success, herr::NETDB_SUCCESS, addrs))
}

/// The `switch (errno)` after a failed `__res_context_search` in `nss_dns`.
fn search_failed(res: &mut Res<'_>, olderr: i32) -> Called {
    let mut h = res.h_errno;
    let status = match res.errno {
        errno::ESRCH => {
            h = herr::TRY_AGAIN;
            Status::TryAgain
        }
        errno::EMFILE | errno::ENFILE => {
            h = herr::NETDB_INTERNAL;
            Status::Unavail
        }
        errno::ECONNREFUSED | errno::ETIMEDOUT => Status::Unavail,
        _ => Status::NotFound,
    };
    let e = if h == herr::TRY_AGAIN {
        errno::EAGAIN
    } else {
        olderr
    };
    res.errno = e;
    res.h_errno = h;
    Called::new(status, Some(h), Some(e))
}

/// `_nss_dns_gethostbyname4_r`.
pub fn dns_gethostbyname4(res: &mut Res<'_>, name: &[u8]) -> Result<Called> {
    if !res_hnok(name) {
        return Ok(Called::new(
            Status::NotFound,
            Some(herr::HOST_NOT_FOUND),
            None,
        ));
    }
    let mut name = name.to_vec();
    if !name.contains(&b'.')
        && let Some(alias) = res.hostalias(&name)
    {
        name = alias;
    }
    let olderr = res.errno;
    let noaaaa = res.conf.options & super::conf::opt::NOAAAA != 0;
    let mut a = Answers {
        a1: Ans1::new(2048),
        a2: None,
        resplen2: 0,
        pair: !noaaaa,
    };
    let n = res.search(&name, if noaaaa { Some(T_A) } else { None }, &mut a)?;
    if n < 0 {
        return Ok(search_failed(res, olderr));
    }
    let mut tuples = Vec::new();
    let p1: Vec<u8> =
        a.a1.current()
            .get(..n as usize)
            .unwrap_or_default()
            .to_vec();
    let mut status = Status::NotFound;
    let mut h = res.h_errno;
    if n > 0 {
        let (s, hh) = getanswer_slice(&p1, &mut tuples)?;
        status = s;
        h = hh;
    }
    if !noaaaa
        && matches!(status, Status::Success | Status::NotFound)
        && let Some(p2) = a.a2.as_deref()
        && a.resplen2 > 0
    {
        let p2 = p2.get(..a.resplen2 as usize).unwrap_or(p2).to_vec();
        let (s2, h2) = getanswer_slice(&p2, &mut tuples)?;
        h = h2;
        if status != Status::Success && s2 != Status::NotFound {
            status = s2;
        }
    }
    res.h_errno = h;
    let mut c = Called::new(status, Some(h), None);
    c.tuples = tuples;
    Ok(c)
}

/// `_nss_dns_gethostbyname3_r` for `AF_INET` or `AF_INET6`.
pub fn dns_gethostbyname3(res: &mut Res<'_>, name: &[u8], af: i32) -> Result<Called> {
    let qtype = if af == AF_INET { T_A } else { T_AAAA };
    let mut name = name.to_vec();
    if !name.contains(&b'.')
        && let Some(alias) = res.hostalias(&name)
    {
        name = alias;
    }
    let olderr = res.errno;
    let mut a = Answers {
        a1: Ans1::new(1024),
        a2: None,
        resplen2: 0,
        pair: false,
    };
    let n = res.search(&name, Some(qtype), &mut a)?;
    if n < 0 {
        return Ok(search_failed(res, olderr));
    }
    let p: Vec<u8> =
        a.a1.current()
            .get(..n as usize)
            .unwrap_or_default()
            .to_vec();
    let (status, h, mut addrs) = getanswer_r(&p, qtype)?;
    res.h_errno = h;
    if status == Status::Success && qtype == T_A && !res.conf.sortlist.is_empty() {
        addrsort(&res.conf.sortlist, &mut addrs);
    }
    let mut c = Called::new(
        status,
        Some(h),
        if status == Status::Success {
            None
        } else {
            Some(errno::ENOENT)
        },
    );
    if status == Status::Unavail {
        c.errno = None;
    }
    c.tuples = addrs
        .into_iter()
        .map(|addr| Tuple {
            family: af,
            addr,
            scopeid: 0,
        })
        .collect();
    Ok(c)
}

/// `addrsort` (`sortlist`, at most 35 addresses).
fn addrsort(sortlist: &[([u8; 4], [u8; 4])], ap: &mut [Vec<u8>]) {
    let num = ap.len().min(35);
    let mut aval: Vec<usize> = Vec::with_capacity(num);
    let mut needsort = 0;
    for i in 0..num {
        let a = ap.get(i).map_or([0; 4], |v| {
            [
                v.first().copied().unwrap_or(0),
                v.get(1).copied().unwrap_or(0),
                v.get(2).copied().unwrap_or(0),
                v.get(3).copied().unwrap_or(0),
            ]
        });
        let j = sortlist
            .iter()
            .position(|(addr, mask)| {
                let m = u32::from_be_bytes(*mask);
                u32::from_be_bytes(*addr) == u32::from_be_bytes(a) & m
            })
            .unwrap_or(sortlist.len());
        aval.push(j);
        if needsort == 0 && i > 0 && aval.get(i - 1).is_some_and(|&p| j < p) {
            needsort = i;
        }
    }
    if needsort == 0 {
        return;
    }
    while needsort < num {
        needsort += 1;
        let mut j = needsort as isize - 2;
        while j >= 0 {
            let ju = j as usize;
            if aval.get(ju) > aval.get(ju + 1) {
                aval.swap(ju, ju + 1);
                ap.swap(ju, ju + 1);
            } else {
                break;
            }
            j -= 1;
        }
    }
}

/// A module `dlopen` cannot load: no lookup function (`UNAVAIL`, `NETDB_INTERNAL`, `EBUSY`).
pub fn missing_module() -> Called {
    Called::new(
        Status::Unavail,
        Some(herr::NETDB_INTERNAL),
        Some(errno::EBUSY),
    )
}

/// Whether the module needs emulation that is not available.
pub fn check_module(m: Module, name: &[u8]) -> Result<()> {
    match m {
        Module::Present => Err(unsupported(format!(
            "NSS module {} (a shared library glibc would load)",
            String::from_utf8_lossy(name)
        ))),
        Module::Builtin | Module::Absent => Ok(()),
    }
}
