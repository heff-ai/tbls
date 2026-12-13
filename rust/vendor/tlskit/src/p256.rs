//! NIST P-256 (secp256r1): key generation from caller-supplied octets, public-key validation and ECDH.
//!
//! Domain parameters are those of NIST SP 800-186 section 3.2.1.3 (`a = -3`, `h = 1`); the hex strings below
//! are copied from that section. ECDSA over this curve is in [`crate::ecdsa::p256`].

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<4> = Curve::new(
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
);

nist_curve_api!(4, 32, 65, "P-256", 0xff);
