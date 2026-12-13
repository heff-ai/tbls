//! NIST P-384 (secp384r1): key generation from caller-supplied octets, public-key validation and ECDH.
//!
//! Domain parameters are those of NIST SP 800-186 section 3.2.1.4 (`a = -3`, `h = 1`); the hex strings below
//! are copied from that section. ECDSA over this curve is in [`crate::ecdsa::p384`].

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<6> = Curve::new(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
);

nist_curve_api!(6, 48, 97, "P-384", 0xff);
