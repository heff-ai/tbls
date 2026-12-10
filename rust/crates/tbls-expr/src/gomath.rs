//! Port of Go `math.Pow` (pure Go implementation used on amd64) for the cases
//! that do not need `Exp`/`Log`.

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
    let yf = ay - yi;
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
        // needs Go's Exp/Log implementations
        let _ = &mut yi;
        return unsup("fractional exponent");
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
