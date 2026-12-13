//! NIST P-521 (secp521r1): key generation from caller-supplied octets, public-key validation and ECDH.
//!
//! Domain parameters are those of NIST SP 800-186 section 3.2.1.5 (`a = -3`, `h = 1`, `p = 2^521 - 1`); the hex
//! strings below are copied from that section and left-padded with zeros to nine limbs. ECDSA over this curve is in
//! [`crate::ecdsa::p521`].

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<9> = Curve::new(
    "00000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "00000000000001fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    "0000000000000051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
    "00000000000000c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
    "000000000000011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
);

nist_curve_api!(9, 66, 133, "P-521", 0x01);
