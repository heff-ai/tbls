//! SQLite's own binary/decimal floating-point conversions (util.c of 3.54.1): `powerOfTen`,
//! `sqlite3Fp2Convert10` (double to decimal digits, used by `sqlite3FpDecode`, hence by
//! every REAL-to-text conversion and printf) and `sqlite3Fp10Convert2` (decimal to double,
//! used by `sqlite3AtoF`). They use 96-bit approximations of the powers of ten, so their
//! results can differ in the last digit from a correctly rounded conversion; text produced or
//! parsed by SQLite is reproduced exactly only with these.

const POWERSOF10_FIRST: i32 = -348;
const POWERSOF10_LAST: i32 = 347;

const A_BASE: [u64; 27] = [
    0x8000000000000000,
    0xa000000000000000,
    0xc800000000000000,
    0xfa00000000000000,
    0x9c40000000000000,
    0xc350000000000000,
    0xf424000000000000,
    0x9896800000000000,
    0xbebc200000000000,
    0xee6b280000000000,
    0x9502f90000000000,
    0xba43b74000000000,
    0xe8d4a51000000000,
    0x9184e72a00000000,
    0xb5e620f480000000,
    0xe35fa931a0000000,
    0x8e1bc9bf04000000,
    0xb1a2bc2ec5000000,
    0xde0b6b3a76400000,
    0x8ac7230489e80000,
    0xad78ebc5ac620000,
    0xd8d726b7177a8000,
    0x878678326eac9000,
    0xa968163f0a57b400,
    0xd3c21bcecceda100,
    0x84595161401484a0,
    0xa56fa5b99019a5c8,
];

const A_SCALE: [u64; 26] = [
    0x8049a4ac0c5811ae,
    0xcf42894a5dce35ea,
    0xa76c582338ed2621,
    0x873e4f75e2224e68,
    0xda7f5bf590966848,
    0xb080392cc4349dec,
    0x8e938662882af53e,
    0xe65829b3046b0afa,
    0xba121a4650e4ddeb,
    0x964e858c91ba2655,
    0xf2d56790ab41c2a2,
    0xc428d05aa4751e4c,
    0x9e74d1b791e07e48,
    0xcccccccccccccccc,
    0xcecb8f27f4200f3a,
    0xa70c3c40a64e6c51,
    0x86f0ac99b4e8dafd,
    0xda01ee641a708de9,
    0xb01ae745b101e9e4,
    0x8e41ade9fbebc27d,
    0xe5d3ef282a242e81,
    0xb9a74a0637ce2ee1,
    0x95f83d0a1fb69cd9,
    0xf24a01a73cf2dccf,
    0xc3b8358109e84f07,
    0x9e19db92b4e31ba9,
];

const A_SCALE_LO: [u32; 26] = [
    0x205b896d, 0x52064cad, 0xaf2af2b8, 0x5a7744a7, 0xaf39a475, 0xbd8d794e, 0x547eb47b, 0x0cb4a5a3,
    0x92f34d62, 0x3a6a07f9, 0xfae27299, 0xaa97e14c, 0x775ea265, 0xcccccccc, 0x00000000, 0x999090b6,
    0x69a028bb, 0xe80e6f48, 0x5ec05dd0, 0x14588f14, 0x8f1668c9, 0x6d953e2c, 0x4abdaf10, 0xbc633b39,
    0x0a862f81, 0x6c07a2c2,
];

fn mul128(a: u64, b: u64) -> (u64, u64) {
    let r = u128::from(a) * u128::from(b);
    ((r >> 64) as u64, r as u64)
}

fn mul160(a: u64, a_lo: u32, b: u64) -> (u64, u32) {
    let mut r = u128::from(a) * u128::from(b);
    r += (u128::from(a_lo) * u128::from(b)) >> 32;
    ((r >> 64) as u64, ((r >> 32) & 0xffff_ffff) as u32)
}

fn pwr10to2(p: i32) -> i32 {
    (p * 108853) >> 15
}

fn pwr2to10(p: i32) -> i32 {
    (p * 78913) >> 18
}

/// `powerOfTen`: 10^p as a 96-bit mantissa (high 64 bits, low 32 bits).
fn power_of_ten(p: i32) -> (u64, u32) {
    let at = |t: &[u64], i: i32| usize::try_from(i).ok().and_then(|i| t.get(i)).copied();
    let (g, n);
    if p < 0 {
        if p == -1 {
            return (
                A_SCALE.get(13).copied().unwrap_or(0),
                A_SCALE_LO.get(13).copied().unwrap_or(0),
            );
        }
        let mut gg = p / 27;
        let mut nn = p % 27;
        if nn != 0 {
            gg -= 1;
            nn += 27;
        }
        g = gg;
        n = nn;
    } else if p < 27 {
        return (at(&A_BASE, p).unwrap_or(0), 0);
    } else {
        g = p / 27;
        n = p % 27;
    }
    let s = at(&A_SCALE, g + 13).unwrap_or(0);
    let s_lo = usize::try_from(g + 13)
        .ok()
        .and_then(|i| A_SCALE_LO.get(i))
        .copied()
        .unwrap_or(0);
    if n == 0 {
        return (s, s_lo);
    }
    let (mut x, mut lo) = mul160(s, s_lo, at(&A_BASE, n).unwrap_or(0));
    if x & (1u64 << 63) == 0 {
        x = (x << 1) | u64::from((lo >> 31) & 1);
        lo = (lo << 1) | 1;
    }
    (x, lo)
}

/// `sqlite3Fp2Convert10(m, e, n)`: the value m·2^e as D·10^P with D of n or n+1 digits
/// (truncated, or rounded half up for n = 18).
fn fp2convert10(m: u64, e: i32, n: i32) -> (u64, i32) {
    let p = n - 1 - pwr2to10(e + 63);
    let (h, _) = mul128(m, power_of_ten(p).0);
    let d = if n == 18 {
        let sh = -(e + pwr10to2(p) + 2);
        let h = h.checked_shr(u32::try_from(sh).unwrap_or(0)).unwrap_or(0);
        (h + ((h << 1) & 2)) >> 1
    } else {
        let sh = -(e + pwr10to2(p) + 1);
        h.checked_shr(u32::try_from(sh).unwrap_or(0)).unwrap_or(0)
    };
    (d, -p)
}

/// The decimal digits of a positive finite double as `sqlite3FpDecode` extracts them before
/// rounding: `(digits, iDP)` with `nd` = (iRound <= 0 || iRound >= 18) ? 18 : iRound + 1.
pub fn decimal_digits(a: f64, nd: i32) -> (Vec<u8>, i32) {
    let bits = a.to_bits();
    let be = ((bits >> 52) & 0x7ff) as i32;
    let mut v = bits & 0x000f_ffff_ffff_ffff;
    let e;
    if be == 0 {
        let nn = v.leading_zeros() as i32;
        v <<= nn;
        e = -1074 - nn;
    } else {
        v = (v << 11) | (1u64 << 63);
        e = be - 1086;
    }
    let (d, exp) = fp2convert10(v, e, nd);
    let digits = d.to_string().into_bytes();
    let n = digits.len() as i32;
    (digits, n + exp)
}

/// `sqlite3Fp10Convert2(d, p)`: the double nearest d·10^p as SQLite computes it.
pub fn fp10convert2(d: u64, p: i32) -> f64 {
    if d == 0 {
        return 0.0;
    }
    if p < POWERSOF10_FIRST {
        return 0.0;
    }
    if p > POWERSOF10_LAST {
        return f64::INFINITY;
    }
    let b = 64 - d.leading_zeros() as i32;
    let lp = pwr10to2(p);
    let mut e = 53 - b - lp;
    if e > 1074 {
        if e >= 1130 {
            return 0.0;
        }
        e = 1074;
    }
    let s = -(e - (64 - b) + lp + 3);
    let (mut pwr10h, mut pwr10l) = power_of_ten(p);
    if pwr10l != 0 {
        pwr10h = pwr10h.wrapping_add(1);
        pwr10l = !pwr10l;
    }
    let x = d << (64 - b);
    let (mut hi, lo) = mul128(x, pwr10h);
    let mid1 = (lo >> 32) as u32;
    let mut sticky: u64 = 1;
    let mask = 1u64
        .checked_shl(u32::try_from(s).unwrap_or(0))
        .unwrap_or(0)
        .wrapping_sub(1);
    if hi & mask == 0 {
        let (h2, _) = mul128(x, u64::from(pwr10l) << 32);
        let mid2 = (h2 >> 32) as u32;
        sticky = u64::from(mid1.wrapping_sub(mid2) > 1);
        if mid1 < mid2 {
            hi = hi.wrapping_sub(1);
        }
    }
    let mut u = hi.checked_shr(u32::try_from(s).unwrap_or(0)).unwrap_or(0) | sticky;
    let adj = u64::from(u >= (1u64 << 55) - 2);
    if adj == 1 {
        u = (u >> adj) | (u & 1);
        e -= 1;
    }
    let mut m = (u + 1 + ((u >> 2) & 1)) >> 2;
    if e <= -972 {
        return f64::INFINITY;
    }
    if m & (1u64 << 52) != 0 {
        m = (m & !(1u64 << 52)) | (((1075 - e) as u64) << 52);
    }
    f64::from_bits(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_and_back() {
        // 9223372036854775807 * 123456789012 renders as 1.1386878955331607e+30 in the Go
        // build (a correctly rounded conversion gives ...608).
        let r = 9_223_372_036_854_775_807_i64 as f64 * 123_456_789_012.0;
        let (d, idp) = decimal_digits(r, 18);
        assert_eq!(idp, 31);
        assert!(
            d.starts_with(b"113868789553316"),
            "{}",
            String::from_utf8_lossy(&d)
        );
        for (v, p) in [
            (1u64, 0),
            (15, -1),
            (123456789, 3),
            (5, -324),
            (17976931348623157, 292),
        ] {
            let want: f64 = format!("{v}e{p}").parse().unwrap_or(0.0);
            assert_eq!(fp10convert2(v, p), want, "{v}e{p}");
        }
    }
}
