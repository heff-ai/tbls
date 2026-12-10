//! RFC 6724 destination address selection (`addrselect.go`).

use std::net::{SocketAddr, UdpSocket};

use crate::ip::Ip;

/// `ipAttr`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Attr {
    scope: u8,
    precedence: u8,
    label: u8,
}

/// `rfc6724policyTable.Classify` (prefix, bits, precedence, label), on 16-byte addresses.
const POLICY: [([u8; 16], u32, u8, u8); 9] = [
    ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128, 50, 0),
    (
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0],
        96,
        35,
        4,
    ),
    ([0; 16], 96, 1, 3),
    (
        [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
        5,
        5,
    ),
    (
        [0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        16,
        30,
        2,
    ),
    (
        [0x3f, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        16,
        1,
        12,
    ),
    (
        [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        10,
        1,
        11,
    ),
    (
        [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        7,
        3,
        13,
    ),
    ([0; 16], 0, 40, 1),
];

fn prefix_contains(prefix: &[u8; 16], bits: u32, ip: &[u8; 16]) -> bool {
    let p = u128::from_be_bytes(*prefix);
    let a = u128::from_be_bytes(*ip);
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits)
    };
    (p ^ a) & mask == 0
}

fn classify_scope(ip: &Ip) -> u8 {
    match *ip {
        Ip::V4([a, b, _, _]) => {
            if a == 127 || (a == 169 && b == 254) {
                0x2
            } else {
                0xe
            }
        }
        Ip::V6(v) => {
            let b0 = v.first().copied().unwrap_or(0);
            let b1 = v.get(1).copied().unwrap_or(0);
            if u128::from_be_bytes(v) == 1 || (b0 == 0xfe && b1 & 0xc0 == 0x80) {
                0x2
            } else if b0 == 0xff {
                b1 & 0xf
            } else if b0 == 0xfe && b1 & 0xc0 == 0xc0 {
                0x5
            } else {
                0xe
            }
        }
    }
}

fn attr_of(ip: Option<&Ip>) -> Attr {
    let Some(ip) = ip else {
        return Attr::default();
    };
    let b = ip.to16();
    let (precedence, label) = POLICY
        .iter()
        .find(|(p, bits, _, _)| prefix_contains(p, *bits, &b))
        .map(|&(_, _, pr, l)| (pr, l))
        .unwrap_or((0, 0));
    Attr {
        scope: classify_scope(ip),
        precedence,
        label,
    }
}

/// `commonPrefixLen` for two IPv6 addresses (only the first 64 bits count).
fn common_prefix_len(a: &Ip, b: &Ip) -> u32 {
    match (a, b) {
        (Ip::V6(x), Ip::V6(y)) => {
            let x = u64::from_be_bytes(
                <[u8; 8]>::try_from(x.get(..8).unwrap_or(&[0; 8])).unwrap_or([0; 8]),
            );
            let y = u64::from_be_bytes(
                <[u8; 8]>::try_from(y.get(..8).unwrap_or(&[0; 8])).unwrap_or([0; 8]),
            );
            (x ^ y).leading_zeros()
        }
        _ => 0,
    }
}

/// `compareByRFC6724`: negative prefers `a`.
fn compare(a: (&Ip, Option<&Ip>), b: (&Ip, Option<&Ip>)) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let (da, sa) = a;
    let (db, sb) = b;
    let (Some(sa_ip), Some(sb_ip)) = (sa, sb) else {
        return match (sa, sb) {
            (None, None) => Equal,
            (_, None) => Less,
            _ => Greater,
        };
    };
    let (ada, adb) = (attr_of(Some(da)), attr_of(Some(db)));
    let (asa, asb) = (attr_of(Some(sa_ip)), attr_of(Some(sb_ip)));
    if ada.scope == asa.scope && adb.scope != asb.scope {
        return Less;
    }
    if ada.scope != asa.scope && adb.scope == asb.scope {
        return Greater;
    }
    if asa.label == ada.label && asb.label != adb.label {
        return Less;
    }
    if asa.label != ada.label && asb.label == adb.label {
        return Greater;
    }
    if ada.precedence != adb.precedence {
        return adb.precedence.cmp(&ada.precedence);
    }
    if ada.scope != adb.scope {
        return ada.scope.cmp(&adb.scope);
    }
    if !da.is4() && !db.is4() {
        let ca = common_prefix_len(sa_ip, da);
        let cb = common_prefix_len(sb_ip, db);
        if ca != cb {
            return cb.cmp(&ca);
        }
    }
    Equal
}

/// `srcAddrs`: the source address the kernel picks for each destination (a connected UDP
/// socket to port 53), `None` when it cannot.
pub fn src_addrs(addrs: &[(Ip, String)]) -> Vec<Option<Ip>> {
    addrs
        .iter()
        .map(|(ip, zone)| {
            let bind: SocketAddr = match ip {
                Ip::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
                Ip::V6(_) => SocketAddr::from(([0u16; 8], 0)),
            };
            let s = UdpSocket::bind(bind).ok()?;
            s.connect(crate::ip::socket_addr(ip, zone, 53)).ok()?;
            Some(Ip::from_std(s.local_addr().ok()?.ip()))
        })
        .collect()
}

/// `sortByRFC6724withSrcs`: Go's `slices.SortStableFunc` (insertion sort in blocks of 20,
/// then `symMerge`), kept as is because the comparison is not a strict weak order.
pub fn sort_with_srcs<T: Clone>(addrs: &mut [(Ip, T)], srcs: &[Option<Ip>]) {
    if addrs.len() < 2 || addrs.len() != srcs.len() {
        return;
    }
    let mut v: Vec<(Ip, Option<Ip>, usize)> = addrs
        .iter()
        .zip(srcs.iter().copied())
        .enumerate()
        .map(|(i, ((ip, _), s))| (*ip, s, i))
        .collect();
    let n = v.len();
    stable(&mut v, n);
    let orig: Vec<(Ip, T)> = addrs.to_vec();
    for (slot, (_, _, i)) in addrs.iter_mut().zip(v) {
        if let Some(a) = orig.get(i) {
            *slot = a.clone();
        }
    }
}

type Item = (Ip, Option<Ip>, usize);

/// `cmp(data[i], data[j]) < 0`.
fn less(d: &[Item], i: usize, j: usize) -> bool {
    match (d.get(i), d.get(j)) {
        (Some(x), Some(y)) => {
            compare((&x.0, x.1.as_ref()), (&y.0, y.1.as_ref())) == std::cmp::Ordering::Less
        }
        _ => false,
    }
}

fn swap(d: &mut [Item], i: usize, j: usize) {
    if i < d.len() && j < d.len() {
        d.swap(i, j);
    }
}

fn insertion_sort(d: &mut [Item], a: usize, b: usize) {
    for i in a + 1..b {
        let mut j = i;
        while j > a && less(d, j, j - 1) {
            swap(d, j, j - 1);
            j -= 1;
        }
    }
}

fn stable(d: &mut [Item], n: usize) {
    let mut block = 20;
    let (mut a, mut b) = (0, block);
    while b <= n {
        insertion_sort(d, a, b);
        a = b;
        b += block;
    }
    insertion_sort(d, a, n);
    while block < n {
        a = 0;
        b = 2 * block;
        while b <= n {
            sym_merge(d, a, a + block, b);
            a = b;
            b += 2 * block;
        }
        let m = a + block;
        if m < n {
            sym_merge(d, a, m, n);
        }
        block *= 2;
    }
}

fn sym_merge(d: &mut [Item], a: usize, m: usize, b: usize) {
    if m - a == 1 {
        let (mut i, mut j) = (m, b);
        while i < j {
            let h = (i + j) >> 1;
            if less(d, h, a) {
                i = h + 1;
            } else {
                j = h;
            }
        }
        let mut k = a;
        while k + 1 < i {
            swap(d, k, k + 1);
            k += 1;
        }
        return;
    }
    if b - m == 1 {
        let (mut i, mut j) = (a, m);
        while i < j {
            let h = (i + j) >> 1;
            if !less(d, m, h) {
                i = h + 1;
            } else {
                j = h;
            }
        }
        let mut k = m;
        while k > i {
            swap(d, k, k - 1);
            k -= 1;
        }
        return;
    }
    let mid = (a + b) >> 1;
    let n = mid + m;
    let (mut start, mut r) = if m > mid { (n - b, mid) } else { (a, m) };
    let p = n - 1;
    while start < r {
        let c = (start + r) >> 1;
        if !less(d, p - c, c) {
            start = c + 1;
        } else {
            r = c;
        }
    }
    let end = n - start;
    if start < m && m < end {
        rotate(d, start, m, end);
    }
    if a < start && start < mid {
        sym_merge(d, a, start, mid);
    }
    if mid < end && end < b {
        sym_merge(d, mid, end, b);
    }
}

fn swap_range(d: &mut [Item], a: usize, b: usize, n: usize) {
    for i in 0..n {
        swap(d, a + i, b + i);
    }
}

fn rotate(d: &mut [Item], a: usize, m: usize, b: usize) {
    let (mut i, mut j) = (m - a, b - m);
    while i != j {
        if i > j {
            swap_range(d, m - i, m, j);
            i -= j;
        } else {
            swap_range(d, m - i, m + j - i, i);
            j -= i;
        }
    }
    swap_range(d, m - i, m, i);
}

/// `sortByRFC6724`.
pub fn sort(addrs: &mut [(Ip, String)]) {
    if addrs.len() < 2 {
        return;
    }
    let srcs = src_addrs(addrs);
    sort_with_srcs(addrs, &srcs);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ip {
        crate::ip::parse_addr(s)
            .map(|(i, _)| i)
            .unwrap_or(Ip::V4([0; 4]))
    }

    #[test]
    fn go_test_vectors() {
        // Go's addrselect_test.go TestSortByRFC6724 (with its reversed runs).
        type Case<'a> = (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>, bool);
        let cases: Vec<Case> = vec![
            (
                vec!["2001:db8:1::1", "198.51.100.121"],
                vec!["2001:db8:1::2", "169.254.13.78"],
                vec!["2001:db8:1::1", "198.51.100.121"],
                true,
            ),
            (
                vec!["2001:db8:1::1", "198.51.100.121"],
                vec!["fe80::1", "198.51.100.117"],
                vec!["198.51.100.121", "2001:db8:1::1"],
                true,
            ),
            (
                vec!["2001:db8:1::1", "10.1.2.3"],
                vec!["2001:db8:1::2", "10.1.2.4"],
                vec!["2001:db8:1::1", "10.1.2.3"],
                true,
            ),
            (
                vec!["2001:db8:1::1", "fe80::1"],
                vec!["2001:db8:1::2", "fe80::2"],
                vec!["fe80::1", "2001:db8:1::1"],
                true,
            ),
            (
                vec![
                    "54.83.193.112",
                    "184.72.238.214",
                    "23.23.172.185",
                    "75.101.148.21",
                    "23.23.134.56",
                    "23.21.50.150",
                ],
                vec!["10.2.3.4"; 6],
                vec![
                    "54.83.193.112",
                    "184.72.238.214",
                    "23.23.172.185",
                    "75.101.148.21",
                    "23.23.134.56",
                    "23.21.50.150",
                ],
                false,
            ),
        ];
        for (addrs, srcs, want, reverse) in cases {
            let mut runs = vec![(addrs.clone(), srcs.clone())];
            if reverse {
                let mut a = addrs.clone();
                let mut s = srcs.clone();
                a.reverse();
                s.reverse();
                runs.push((a, s));
            }
            for (addrs, srcs) in runs {
                let mut a: Vec<(Ip, ())> = addrs.iter().map(|s| (ip(s), ())).collect();
                let s: Vec<Option<Ip>> = srcs.iter().map(|o| Some(ip(o))).collect();
                sort_with_srcs(&mut a, &s);
                let got: Vec<String> = a.iter().map(|(i, _)| i.go_string()).collect();
                assert_eq!(got, want);
            }
        }
        // No source address sorts last.
        let mut a = vec![(ip("::1"), ()), (ip("127.0.0.1"), ())];
        sort_with_srcs(&mut a, &[None, Some(ip("127.0.0.1"))]);
        assert_eq!(a.first().map(|x| x.0.go_string()), Some("127.0.0.1".into()));
    }
}
