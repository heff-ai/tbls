//! The rtnetlink dumps glibc's `__check_pf` (`RTM_GETADDR`) and `__check_native`
//! (`RTM_GETLINK`) read.

use std::io::IoSliceMut;
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind,
    getsockname, recvmsg, sendto, socket,
};

const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ROOT: u16 = 0x100;
const NLM_F_MATCH: u16 = 0x200;

/// One `struct in6addrinfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct In6AddrInfo {
    /// `in6ai_deprecated` (1) | `in6ai_homeaddress` (2).
    pub flags: u8,
    /// Prefix length.
    pub prefixlen: u8,
    /// Interface index.
    pub index: u32,
    /// The address (IPv4 as IPv4-mapped).
    pub addr: [u8; 16],
}

/// What `__check_pf` reports.
#[derive(Debug, Clone, Default)]
pub struct CheckPf {
    /// Address information (empty unless a non-loopback IPv6 address exists).
    pub in6ai: Vec<In6AddrInfo>,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_ne_bytes([b.get(o).copied().unwrap_or(0), b.get(o + 1).copied().unwrap_or(0)])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes([
        b.get(o).copied().unwrap_or(0),
        b.get(o + 1).copied().unwrap_or(0),
        b.get(o + 2).copied().unwrap_or(0),
        b.get(o + 3).copied().unwrap_or(0),
    ])
}

/// A dump request (`struct nlmsghdr` + `struct rtgenmsg` + 3 bytes of padding), its
/// messages handed to `f` until `NLMSG_DONE`. `None` on failure.
fn dump(msg_type: u16, buf_size: usize, mut f: impl FnMut(u16, &[u8]) -> bool) -> Option<()> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
    .ok()?;
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0)).ok()?;
    let me: NetlinkAddr = getsockname(fd.as_raw_fd()).ok()?;
    let pid = me.pid();
    let seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1);
    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&20u32.to_ne_bytes());
    req.extend_from_slice(&msg_type.to_ne_bytes());
    req.extend_from_slice(&(NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST).to_ne_bytes());
    req.extend_from_slice(&seq.to_ne_bytes());
    req.extend_from_slice(&0u32.to_ne_bytes());
    req.extend_from_slice(&[0, 0, 0, 0]);
    sendto(fd.as_raw_fd(), &req, &NetlinkAddr::new(0, 0), MsgFlags::empty()).ok()?;
    let mut buf = vec![0u8; buf_size];
    loop {
        let (n, from_pid, trunc) = {
            let mut iov = [IoSliceMut::new(&mut buf)];
            let m = recvmsg::<NetlinkAddr>(fd.as_raw_fd(), &mut iov, None, MsgFlags::empty()).ok()?;
            (
                m.bytes,
                m.address.map_or(0, |a| a.pid()),
                m.flags.contains(MsgFlags::MSG_TRUNC),
            )
        };
        if trunc {
            return None;
        }
        let mut off = 0usize;
        let data = buf.get(..n)?;
        let mut done = false;
        while off + 16 <= data.len() {
            let len = u32_at(data, off) as usize;
            if len < 16 || off + len > data.len() {
                break;
            }
            let t = u16_at(data, off + 4);
            let s = u32_at(data, off + 8);
            let p = u32_at(data, off + 12);
            if from_pid == 0 && p == pid && s == seq {
                if t == NLMSG_DONE {
                    done = true;
                } else if !f(t, data.get(off + 16..off + len).unwrap_or_default()) {
                    return Some(());
                }
            }
            off += (len + 3) & !3;
        }
        if done {
            return Some(());
        }
    }
}

/// `__check_pf`: `None` when the dump failed (glibc then has no information).
pub fn check_pf() -> Option<CheckPf> {
    let mut out: Vec<In6AddrInfo> = Vec::new();
    let mut seen_ipv6 = false;
    dump(RTM_GETADDR, 4096, |t, body| {
        if t != RTM_NEWADDR {
            return true;
        }
        let family = body.first().copied().unwrap_or(0);
        if family != 2 && family != 10 {
            return true;
        }
        let prefixlen = body.get(1).copied().unwrap_or(0);
        let flags = body.get(2).copied().unwrap_or(0);
        let index = u32_at(body, 4);
        let mut local: Option<&[u8]> = None;
        let mut address: Option<&[u8]> = None;
        let mut off = 8usize;
        while off + 4 <= body.len() {
            let rlen = usize::from(u16_at(body, off));
            let rtype = u16_at(body, off + 2);
            if rlen < 4 || off + rlen > body.len() {
                break;
            }
            let d = body.get(off + 4..off + rlen).unwrap_or_default();
            if rtype == 2 {
                local = Some(d);
            } else if rtype == 1 {
                address = Some(d);
                break;
            }
            off += (rlen + 3) & !3;
        }
        let Some(a) = address.or(local) else {
            return true;
        };
        let mut addr = [0u8; 16];
        if family == 2 {
            addr[10] = 0xff;
            addr[11] = 0xff;
            for (d, s) in addr.iter_mut().skip(12).zip(a.iter()) {
                *d = *s;
            }
        } else {
            for (d, s) in addr.iter_mut().zip(a.iter()) {
                *d = *s;
            }
            if addr != std::net::Ipv6Addr::LOCALHOST.octets() {
                seen_ipv6 = true;
            }
        }
        let f = (if flags & (0x20 | 0x04) != 0 { 1 } else { 0 })
            | (if flags & 0x10 != 0 { 2 } else { 0 });
        out.push(In6AddrInfo {
            flags: f,
            prefixlen,
            index,
            addr,
        });
        true
    })?;
    if !seen_ipv6 {
        out.clear();
    }
    Some(CheckPf { in6ai: out })
}

/// `__check_native`: whether the interfaces `a1`, `a2` are not tunnels (`None`: not found).
pub fn check_native(a1: u32, a2: u32) -> (Option<bool>, Option<bool>) {
    let (mut n1, mut n2) = (None, None);
    let (mut i1, mut i2) = (a1, a2);
    let _ = dump(RTM_GETLINK, 8192, |t, body| {
        if t != RTM_NEWLINK {
            return true;
        }
        let ty = u16_at(body, 2);
        let index = u32_at(body, 4);
        let native = ty != 769 && ty != 768 && ty != 776;
        if i1 == index {
            n1 = Some(native);
            i1 = u32::MAX;
        }
        if i2 == index {
            n2 = Some(native);
            i2 = u32::MAX;
        }
        !(i1 == u32::MAX && i2 == u32::MAX)
    });
    (n1, n2)
}
