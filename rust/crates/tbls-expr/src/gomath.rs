//! Port of Go `math.Pow` as it runs on amd64: the pure Go `pow` with the
//! amd64 assembly `Exp` (with and without FMA, chosen by the CPU like Go's
//! `useFMA`) and `Log`. Other architectures use different `Exp`/`Log`
//! code in Go (and fuse multiply-adds), so a fractional exponent there is
//! reported as not reproduced.

use crate::value::{VResult, unsup};

const SHIFT: u32 = 52;
const MASK: u64 = 0x7FF;
const BIAS: i64 = 1023;

fn normalize(x: f64) -> (f64, i64) {
    const SMALLEST_NORMAL: f64 = 2.2250738585072014e-308;
    if x.abs() < SMALLEST_NORMAL {
        return (x * (1u64 << 52) as f64, -52);
    }
    (x, 0)
}

fn frexp(f: f64) -> (f64, i64) {
    if f == 0.0 || f.is_infinite() || f.is_nan() {
        return (f, 0);
    }
    let (f, mut exp) = normalize(f);
    let mut x = f.to_bits();
    exp += ((x >> SHIFT) & MASK) as i64 - BIAS + 1;
    x &= !(MASK << SHIFT);
    x |= ((-1 + BIAS) as u64) << SHIFT;
    (f64::from_bits(x), exp)
}

fn ldexp(frac: f64, exp: i64) -> f64 {
    if frac == 0.0 || frac.is_infinite() || frac.is_nan() {
        return frac;
    }
    let (frac, e) = normalize(frac);
    let mut exp = exp + e;
    let mut x = frac.to_bits();
    exp += ((x >> SHIFT) & MASK) as i64 - BIAS;
    if exp < -1075 {
        return 0.0f64.copysign(frac);
    }
    if exp > 1023 {
        return if frac < 0.0 {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let mut m = 1.0;
    if exp < -1022 {
        exp += 53;
        m = 1.0 / (1u64 << 53) as f64;
    }
    x &= !(MASK << SHIFT);
    x |= ((exp + BIAS) as u64) << SHIFT;
    m * f64::from_bits(x)
}

fn is_odd_int(x: f64) -> bool {
    if x.abs() >= (1u64 << 53) as f64 {
        return false;
    }
    let xi = x.trunc();
    let xf = x - xi;
    xf == 0.0 && (xi as i64) & 1 == 1
}

/// 2^63 as f64.
const TWO_63: f64 = 9_223_372_036_854_775_808_f64;

pub fn pow(x: f64, y: f64) -> VResult<f64> {
    if y == 0.0 || x == 1.0 {
        return Ok(1.0);
    }
    if y == 1.0 {
        return Ok(x);
    }
    if x.is_nan() || y.is_nan() {
        return Ok(f64::NAN);
    }
    if x == 0.0 {
        if y < 0.0 {
            if x.is_sign_negative() && is_odd_int(y) {
                return Ok(f64::NEG_INFINITY);
            }
            return Ok(f64::INFINITY);
        }
        if y > 0.0 {
            if x.is_sign_negative() && is_odd_int(y) {
                return Ok(x);
            }
            return Ok(0.0);
        }
    }
    if y.is_infinite() {
        if x == -1.0 {
            return Ok(1.0);
        }
        if (x.abs() < 1.0) == (y > 0.0) {
            return Ok(0.0);
        }
        return Ok(f64::INFINITY);
    }
    if x.is_infinite() {
        if x < 0.0 {
            return pow(1.0 / x, -y);
        }
        if y < 0.0 {
            return Ok(0.0);
        }
        if y > 0.0 {
            return Ok(f64::INFINITY);
        }
    }
    if y == 0.5 {
        return Ok(x.sqrt());
    }
    if y == -0.5 {
        return Ok(1.0 / x.sqrt());
    }
    let ay = y.abs();
    let mut yi = ay.trunc();
    let mut yf = (ay - yi).copysign(ay);
    if yf != 0.0 && x < 0.0 {
        return Ok(f64::NAN);
    }
    if yi >= TWO_63 {
        if x == -1.0 {
            return Ok(1.0);
        }
        if (x.abs() < 1.0) == (y > 0.0) {
            return Ok(0.0);
        }
        return Ok(f64::INFINITY);
    }
    let mut a1 = 1.0f64;
    let mut ae: i64 = 0;
    if yf != 0.0 {
        if yf > 0.5 {
            yf -= 1.0;
            yi += 1.0;
        }
        a1 = exp(yf * log(x)?)?;
    }
    let (mut x1, mut xe) = frexp(x);
    let mut i = yi as i64;
    while i != 0 {
        if !(-(1 << 12)..=(1 << 12)).contains(&xe) {
            ae += xe;
            break;
        }
        if i & 1 == 1 {
            a1 *= x1;
            ae += xe;
        }
        x1 *= x1;
        xe <<= 1;
        if x1 < 0.5 {
            x1 += x1;
            xe -= 1;
        }
        i >>= 1;
    }
    if y < 0.0 {
        a1 = 1.0 / a1;
        ae = -ae;
    }
    Ok(ldexp(a1, ae))
}

#[cfg(target_arch = "x86_64")]
fn use_fma() -> bool {
    std::is_x86_feature_detected!("avx") && std::is_x86_feature_detected!("fma")
}

/// `CVTSD2SL`: round to nearest even; out of range gives the "integer
/// indefinite" value.
#[cfg(target_arch = "x86_64")]
fn cvtsd2sl(x: f64) -> i32 {
    let r = x.round_ties_even();
    if r.is_nan() || r < i32::MIN as f64 || r > i32::MAX as f64 {
        i32::MIN
    } else {
        r as i32
    }
}

/// `math.archExp` (exp_amd64.s).
#[cfg(target_arch = "x86_64")]
pub fn exp(x: f64) -> VResult<f64> {
    const LOG2E: f64 = 1.442_695_040_888_963_4;
    const LN2U: f64 = 0.693_147_180_559_662_956_511_601_805_686_950_683_593_75;
    const LN2L: f64 = 0.282_352_905_630_315_771_225_884_481_750_134_360_255_254_120_68e-12;
    const OVERFLOW: f64 = 7.097_827_128_933_84e2;
    const D: [f64; 9] = [
        0.5,
        1.0,
        2.0,
        1.666_666_666_666_666_666_7e-1,
        4.166_666_666_666_666_666_7e-2,
        8.333_333_333_333_333_333_3e-3,
        1.388_888_888_888_888_888_9e-3,
        1.984_126_984_126_984_127e-4,
        2.480_158_730_158_730_158_7e-5,
    ];
    let bits = x.to_bits();
    if bits & !(1u64 << 63) >= 0x7FF0_0000_0000_0000 {
        if bits == 0xFFF0_0000_0000_0000 {
            return Ok(0.0);
        }
        return Ok(x);
    }
    if x > OVERFLOW {
        return Ok(f64::INFINITY);
    }
    let mut bx = cvtsd2sl(LOG2E * x);
    let k = f64::from(bx);
    let mut x0 = x;
    if use_fma() {
        x0 = (-LN2U).mul_add(k, x0);
        x0 = (-LN2L).mul_add(k, x0);
        x0 *= 0.0625;
        let mut x1 = D[8];
        for c in [D[7], D[6], D[5], D[4], D[3], D[0], D[1]] {
            x1 = x1.mul_add(x0, c);
        }
        x0 *= x1;
        for _ in 0..3 {
            let t = D[2] + x0;
            x0 *= t;
        }
        let t = D[2] + x0;
        x0 = x0.mul_add(t, D[1]);
    } else {
        x0 -= LN2U * k;
        x0 -= LN2L * k;
        x0 *= 0.0625;
        let mut x1 = D[8] * x0;
        for c in [D[7], D[6], D[5], D[4], D[3]] {
            x1 += c;
            x1 *= x0;
        }
        x1 += D[0];
        x1 *= x0;
        x1 += D[1];
        x0 *= x1;
        for _ in 0..4 {
            let t = D[2] + x0;
            x0 *= t;
        }
        x0 += D[1];
    }
    // ldexp
    bx = bx.wrapping_add(0x3FF);
    if bx <= 0 {
        if bx < -52 {
            return Ok(0.0);
        }
        let b2 = bx.wrapping_add(0x3FE) as u32;
        x0 *= f64::from_bits((u64::from(b2) << 52) & !0u64);
        return Ok(x0 * f64::from_bits(1u64 << 52));
    }
    if bx >= 0x7FF {
        return Ok(f64::INFINITY);
    }
    Ok(x0 * f64::from_bits((bx as u64) << 52))
}

/// `math.archLog` (log_amd64.s).
#[cfg(target_arch = "x86_64")]
pub fn log(x: f64) -> VResult<f64> {
    const HSQRT2: f64 = 7.071_067_811_865_475_244_01e-01;
    const LN2HI: f64 = 6.931_471_803_691_238_164_90e-01;
    const LN2LO: f64 = 1.908_214_929_270_587_700_02e-10;
    const L1: f64 = 6.666_666_666_666_735_130e-01;
    const L2: f64 = 3.999_999_999_940_941_908e-01;
    const L3: f64 = 2.857_142_874_366_239_149e-01;
    const L4: f64 = 2.222_219_843_214_978_396e-01;
    const L5: f64 = 1.818_357_216_161_805_012e-01;
    const L6: f64 = 1.531_383_769_920_937_332e-01;
    const L7: f64 = 1.479_819_860_511_658_591e-01;
    let bx = x.to_bits();
    if bx & !(1u64 << 63) == 0 {
        return Ok(f64::NEG_INFINITY);
    }
    if (bx as i64) < 0 {
        return Ok(f64::from_bits(0x7FF8_0000_0000_0001));
    }
    if bx >= 0x7FF0_0000_0000_0000 {
        return Ok(x);
    }
    let mut f1 = f64::from_bits((bx & 0x000F_FFFF_FFFF_FFFF) | 0x3FE0_0000_0000_0000);
    let mut k = f64::from((((bx >> 52) & 0x7FF) as i32) - 0x3FE);
    // cmpnlt: !(HSqrt2 < f1) -> f1 <= HSqrt2 (f1 is never NaN here)
    let adj = if HSQRT2 < f1 { 0.0 } else { 1.0 };
    k -= adj;
    f1 *= 1.0 + adj;
    let f = f1 - 1.0;
    let s = f / (2.0 + f);
    let s2 = s * s;
    let s4 = s2 * s2;
    let t1 = s2 * (((L7 * s4 + L5) * s4 + L3) * s4 + L1);
    let t2 = s4 * ((L6 * s4 + L4) * s4 + L2);
    let r = t1 + t2;
    let hfsq = 0.5 * f * f;
    let x3 = s * (hfsq + r) + k * LN2LO;
    let x0 = (hfsq - x3) - f;
    Ok(k * LN2HI - x0)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn exp(_x: f64) -> VResult<f64> {
    unsup("math.Exp differs by CPU architecture in Go (reproduced for amd64 only)")
}

#[cfg(not(target_arch = "x86_64"))]
pub fn log(_x: f64) -> VResult<f64> {
    unsup("math.Log differs by CPU architecture in Go (reproduced for amd64 only)")
}
