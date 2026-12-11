//! Port of Go `math.Pow` as it runs on amd64: the pure Go `pow` with the
//! amd64 assembly `Exp` (with and without FMA, chosen by the CPU like Go's
//! `useFMA`) and `Log`. Other architectures use different `Exp`/`Log`
//! code in Go (and fuse multiply-adds), so a fractional exponent there is
//! reported as not reproduced.

use crate::value::VResult;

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

/// Whether Go's amd64 assembly takes its FMA path (`useFMA`: AVX and FMA present). Other
/// architectures run the amd64 algorithm without FMA (deterministic; see `exp`).
#[cfg(target_arch = "x86_64")]
fn use_fma() -> bool {
    std::is_x86_feature_detected!("avx") && std::is_x86_feature_detected!("fma")
}

#[cfg(not(target_arch = "x86_64"))]
fn use_fma() -> bool {
    false
}

/// `CVTSD2SL`: round to nearest even; out of range gives the "integer
/// indefinite" value.
fn cvtsd2sl(x: f64) -> i32 {
    let r = x.round_ties_even();
    if r.is_nan() || r < i32::MIN as f64 || r > i32::MAX as f64 {
        i32::MIN
    } else {
        r as i32
    }
}

/// `math.archExp` (exp_amd64.s). Go's result on other architectures differs in the last bit
/// for some inputs (arm64 has its own assembly, others the portable code compiled with or
/// without fused multiply-add); this port gives the amd64 result on every architecture, so
/// the answer is deterministic (class G of the decline inventory).
pub fn exp(x: f64) -> VResult<f64> {
    const LOG2E: f64 = f64::from_bits(0x3FF71547652B82FE); // 1.4426950408889634073599246810018920
    const LN2U: f64 = f64::from_bits(0x3FE62E42FEFA3000); // 0.69314718055966295651160180568695068359375
    const LN2L: f64 = f64::from_bits(0x3D53DE6AF278ECE6); // 0.28235290563031577122588448175013436025525412068e-12
    const OVERFLOW: f64 = f64::from_bits(0x40862E42FEFA39EF); // 7.09782712893384e+02
    const D: [f64; 9] = [
        f64::from_bits(0x3FE0000000000000), // 0.5
        f64::from_bits(0x3FF0000000000000), // 1.0
        f64::from_bits(0x4000000000000000), // 2.0
        f64::from_bits(0x3FC5555555555555), // 1.6666666666666666667e-1
        f64::from_bits(0x3FA5555555555555), // 4.1666666666666666667e-2
        f64::from_bits(0x3F81111111111111), // 8.3333333333333333333e-3
        f64::from_bits(0x3F56C16C16C16C17), // 1.3888888888888888889e-3
        f64::from_bits(0x3F2A01A01A01A01A), // 1.9841269841269841270e-4
        f64::from_bits(0x3EFA01A01A01A01A), // 2.4801587301587301587e-5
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
        x0 *= f64::from_bits(u64::from(b2) << 52);
        return Ok(x0 * f64::from_bits(1u64 << 52));
    }
    if bx >= 0x7FF {
        return Ok(f64::INFINITY);
    }
    Ok(x0 * f64::from_bits((bx as u64) << 52))
}

/// `math.archLog` (log_amd64.s).
/// `math.archLog` (log_amd64.s), on every architecture (see [`exp`]).
pub fn log(x: f64) -> VResult<f64> {
    const HSQRT2: f64 = f64::from_bits(0x3FE6A09E667F3BCD); // 7.07106781186547524401e-01
    const LN2HI: f64 = f64::from_bits(0x3FE62E42FEE00000); // 6.93147180369123816490e-01
    const LN2LO: f64 = f64::from_bits(0x3DEA39EF35793C76); // 1.90821492927058770002e-10
    const L1: f64 = f64::from_bits(0x3FE5555555555593); // 6.666666666666735130e-01
    const L2: f64 = f64::from_bits(0x3FD999999997FA04); // 3.999999999940941908e-01
    const L3: f64 = f64::from_bits(0x3FD2492494229359); // 2.857142874366239149e-01
    const L4: f64 = f64::from_bits(0x3FCC71C51D8E78AF); // 2.222219843214978396e-01
    const L5: f64 = f64::from_bits(0x3FC7466496CB03DE); // 1.818357216161805012e-01
    const L6: f64 = f64::from_bits(0x3FC39A09D078C69F); // 1.531383769920937332e-01
    const L7: f64 = f64::from_bits(0x3FC2F112DF3E5244); // 1.479819860511658591e-01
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
