//! The finite-field Diffie-Hellman groups of RFC 7919 (`ffdhe2048` to `ffdhe8192`) for the TLS 1.3 `key_share`
//! (RFC 9846 4.3.8.1, 7.4.1): public values, validation and the shared secret.
//!
//! The five primes are safe primes `p = 2q + 1` with generator 2 (RFC 7919 Appendix A); each hexadecimal constant below
//! was extracted by a script from the text of Appendix A as `rfc_read` returns it (the line ranges are in
//! `docs/sources.md`), never typed, and `tests/ffdhe.rs` checks the structure (the high and low 64 bits set), that
//! `q = (p - 1) / 2` equals the RFC's own `q`, and that both `p` and `q` are prime.
//!
//! * A public value is `Y = 2^x mod p`, encoded big-endian and left-padded with zeros to the length of `p`
//!   (RFC 9846 4.3.8.1); a peer's value is accepted only at exactly that length and with `1 < Y < p - 1`.
//! * The shared secret `Z` is `Y_peer^x mod p`, encoded the same way, **keeping leading zeros** (RFC 9846 7.4.1: TLS 1.3
//!   differs from earlier versions here).
//! * The private exponent is a short one (RFC 7919 5.2): [`Group::exponent_len`] octets with the top bit forced, which
//!   gives at least the exponent size the RFC lists for the group (225, 275, 325, 375 and 400 bits) and keeps the
//!   cost near `exponent bits` squarings, instead of `bits of p`. The exponentiation is the fixed-window ladder of
//!   [`crate::bignum::Uint::mod_exp_secret`] with the ladder length set by the exponent width, a public number.
//!   The shared secret never becomes a trimmed integer.
//! * The subgroup check of RFC 7919 5.1 (`Y^q == 1`) is not done: RFC 9846 asks for `1 < Y < p - 1` only, and the check
//!   costs one more full-width exponentiation. The only information a peer value of order `2q` can extract is the low
//!   bit of an ephemeral exponent, which is used once.
//!
//! FFDHE is not a default of this crate: no `ClientHello` offers these groups unless the caller lists them (decision D9
//! and `docs/notes/ffdhe.md`), and TLS 1.2 never uses them (RFC 10015).

use crate::bignum::Uint;
use crate::ct::Secret;
use crate::error::{Error, Result};
use alloc::vec::Vec;

const P2048: &str = concat!(
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695",
    "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A",
    "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935",
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A",
    "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4",
    "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61",
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005",
    "C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF",
);

const P3072: &str = concat!(
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695",
    "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A",
    "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935",
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A",
    "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4",
    "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61",
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005",
    "C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035B",
    "BC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C",
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF",
    "5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E",
    "0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF",
);

const P4096: &str = concat!(
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695",
    "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A",
    "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935",
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A",
    "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4",
    "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61",
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005",
    "C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035B",
    "BC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C",
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF",
    "5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E",
    "0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB",
    "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A",
    "7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038",
    "092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF",
    "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E655F6AFFFFFFFFFFFFFFFF",
);

const P6144: &str = concat!(
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695",
    "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A",
    "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935",
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A",
    "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4",
    "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61",
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005",
    "C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035B",
    "BC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C",
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF",
    "5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E",
    "0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB",
    "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A",
    "7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038",
    "092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF",
    "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A",
    "4E677D2C38532A3A23BA4442CAF53EA63BB454329B7624C8917BDD64B1C0FD4C",
    "B38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477",
    "A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E",
    "7FB29F8C183023C3587E38DA0077D9B4763E4E4B94B2BBC194C6651E77CAF992",
    "EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538C",
    "D72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B9117",
    "8CCF2DD5CACEF403EC9D1810C6272B045B3B71F9DC6B80D63FDD4A8E9ADB1E69",
    "62A69526D43161C1A41D570D7938DAD4A40E329CD0E40E65FFFFFFFFFFFFFFFF",
);

const P8192: &str = concat!(
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695",
    "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A",
    "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935",
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A",
    "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4",
    "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61",
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005",
    "C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035B",
    "BC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C",
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF",
    "5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E",
    "0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB",
    "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A",
    "7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038",
    "092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF",
    "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A",
    "4E677D2C38532A3A23BA4442CAF53EA63BB454329B7624C8917BDD64B1C0FD4C",
    "B38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477",
    "A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E",
    "7FB29F8C183023C3587E38DA0077D9B4763E4E4B94B2BBC194C6651E77CAF992",
    "EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538C",
    "D72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B9117",
    "8CCF2DD5CACEF403EC9D1810C6272B045B3B71F9DC6B80D63FDD4A8E9ADB1E69",
    "62A69526D43161C1A41D570D7938DAD4A40E329CCFF46AAA36AD004CF600C838",
    "1E425A31D951AE64FDB23FCEC9509D43687FEB69EDD1CC5E0B8CC3BDF64B10EF",
    "86B63142A3AB8829555B2F747C932665CB2C0F1CC01BD70229388839D2AF05E4",
    "54504AC78B7582822846C0BA35C35F5C59160CC046FD8251541FC68C9C86B022",
    "BB7099876A460E7451A8A93109703FEE1C217E6C3826E52C51AA691E0E423CFC",
    "99E9E31650C1217B624816CDAD9A95F9D5B8019488D9C0A0A1FE3075A577E231",
    "83F81D4A3F2FA4571EFC8CE0BA8A4FE8B6855DFE72B0A66EDED2FBABFBE58A30",
    "FAFABE1C5D71A87E2F741EF8C1FE86FEA6BBFDE530677F0D97D11D49F7A8443D",
    "0822E506A9F4614E011E2A94838FF88CD68C8BB7C5C6424CFFFFFFFFFFFFFFFF",
);

/// One of the five RFC 7919 groups, named by its `NamedGroup` code point (RFC 9846 4.3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Group {
    /// `ffdhe2048` (0x0100).
    Ffdhe2048,
    /// `ffdhe3072` (0x0101).
    Ffdhe3072,
    /// `ffdhe4096` (0x0102).
    Ffdhe4096,
    /// `ffdhe6144` (0x0103).
    Ffdhe6144,
    /// `ffdhe8192` (0x0104).
    Ffdhe8192,
}

impl Group {
    /// Every group, smallest first.
    pub const ALL: [Self; 5] = [
        Self::Ffdhe2048,
        Self::Ffdhe3072,
        Self::Ffdhe4096,
        Self::Ffdhe6144,
        Self::Ffdhe8192,
    ];

    /// The `NamedGroup` code point.
    #[must_use]
    pub const fn code_point(self) -> u16 {
        match self {
            Self::Ffdhe2048 => 0x0100,
            Self::Ffdhe3072 => 0x0101,
            Self::Ffdhe4096 => 0x0102,
            Self::Ffdhe6144 => 0x0103,
            Self::Ffdhe8192 => 0x0104,
        }
    }

    /// The group for a code point, or `None` (the private-use range 0x01FC to 0x01FF and every other value included).
    #[must_use]
    pub const fn from_code_point(code: u16) -> Option<Self> {
        match code {
            0x0100 => Some(Self::Ffdhe2048),
            0x0101 => Some(Self::Ffdhe3072),
            0x0102 => Some(Self::Ffdhe4096),
            0x0103 => Some(Self::Ffdhe6144),
            0x0104 => Some(Self::Ffdhe8192),
            _ => None,
        }
    }

    /// The length of the prime in octets, which is the length of every public value and of the shared secret.
    #[must_use]
    pub const fn prime_len(self) -> usize {
        match self {
            Self::Ffdhe2048 => 256,
            Self::Ffdhe3072 => 384,
            Self::Ffdhe4096 => 512,
            Self::Ffdhe6144 => 768,
            Self::Ffdhe8192 => 1024,
        }
    }

    /// The least secret-exponent size in bits RFC 7919 Appendix A recommends for a short exponent (225, 275, 325, 375
    /// and 400).
    #[must_use]
    pub const fn min_exponent_bits(self) -> usize {
        match self {
            Self::Ffdhe2048 => 225,
            Self::Ffdhe3072 => 275,
            Self::Ffdhe4096 => 325,
            Self::Ffdhe6144 => 375,
            Self::Ffdhe8192 => 400,
        }
    }

    /// The octets of the private exponent this crate uses: [`Group::min_exponent_bits`] rounded up to whole octets
    /// (29, 35, 41, 47 and 50). The top bit is forced, so the exponent has exactly `8 * exponent_len()` bits.
    #[must_use]
    pub const fn exponent_len(self) -> usize {
        self.min_exponent_bits().div_ceil(8)
    }

    fn hex(self) -> &'static str {
        match self {
            Self::Ffdhe2048 => P2048,
            Self::Ffdhe3072 => P3072,
            Self::Ffdhe4096 => P4096,
            Self::Ffdhe6144 => P6144,
            Self::Ffdhe8192 => P8192,
        }
    }

    /// The prime `p` as big-endian octets (RFC 7919 Appendix A).
    #[must_use]
    pub fn prime_be(self) -> Vec<u8> {
        self.hex()
            .as_bytes()
            .chunks(2)
            .map(|d| (nibble(d[0]) << 4) | nibble(d[1]))
            .collect()
    }

    fn prime(self) -> Uint {
        Uint::from_be_bytes(&self.prime_be()).expect("the prime fits the integer limit")
    }
}

/// A hexadecimal digit of the compiled-in constants (upper case only).
const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("constant is not upper-case hexadecimal"),
    }
}

/// An ephemeral private exponent. Redacted by `Debug` and overwritten when dropped.
pub struct SecretKey {
    group: Group,
    x: Secret<Vec<u8>>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FFDHE SecretKey(..)")
    }
}

impl SecretKey {
    /// Takes the exponent from `octets` supplied by the caller (this crate has no randomness source): exactly
    /// [`Group::exponent_len`] octets from a cryptographically secure source, with the top bit of the first octet set
    /// here so that the exponent has at least the bits RFC 7919 5.2 lists for the group. Every such value is in
    /// `[2, p - 2]`, so there is no rejection step.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] when `octets` is not [`Group::exponent_len`] long.
    pub fn from_random_octets(group: Group, octets: &[u8]) -> Result<Self> {
        if octets.len() < group.exponent_len() {
            return Err(Error::Truncated);
        }
        if octets.len() > group.exponent_len() {
            return Err(Error::TooLong("ffdhe exponent"));
        }
        let mut x = Secret::new(octets.to_vec());
        x[0] |= 0x80;
        Ok(Self { group, x })
    }

    /// The group this key belongs to.
    #[must_use]
    pub const fn group(&self) -> Group {
        self.group
    }

    fn exponent(&self) -> Uint {
        Uint::from_be_bytes(&self.x).expect("the exponent is short")
    }

    fn bits(&self) -> usize {
        8 * self.group.exponent_len()
    }

    /// The public value `2^x mod p`, left-padded with zeros to [`Group::prime_len`] octets.
    ///
    /// # Panics
    ///
    /// Never for a key made by [`SecretKey::from_random_octets`]: the base 2 is below every `p` and the exponent width
    /// is below the modulus width.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        let p = self.group.prime();
        let y = Uint::from_u64(2)
            .mod_exp_secret_bits(&self.exponent(), self.bits(), &p)
            .expect("2 < p and the exponent width is below the modulus width");
        let bytes = y
            .to_be_bytes_padded(self.group.prime_len())
            .expect("a residue fits the prime length");
        PublicKey {
            group: self.group,
            y: bytes,
        }
    }
}

/// A validated public value: exactly [`Group::prime_len`] octets, `1 < Y < p - 1`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    group: Group,
    y: Vec<u8>,
}

impl PublicKey {
    /// Parses and validates a peer's `key_exchange` (RFC 9846 4.3.8.1): the length must be exactly the length of `p`
    /// (the value is padded on the left with zeros) and `1 < Y < p - 1`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] for a wrong length, [`Error::Invalid`] when `Y <= 1` or `Y >= p - 1`.
    pub fn from_bytes(group: Group, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < group.prime_len() {
            return Err(Error::Truncated);
        }
        if bytes.len() > group.prime_len() {
            return Err(Error::TooLong("ffdhe public value"));
        }
        let y = Uint::from_be_bytes(bytes)?;
        let p = group.prime();
        if y.is_zero() || y.is_one() {
            return Err(Error::Invalid("ffdhe public value is 0 or 1"));
        }
        let p_minus_1 = p.sub(&Uint::one())?;
        if y >= p_minus_1 {
            return Err(Error::Invalid("ffdhe public value is p - 1 or larger"));
        }
        Ok(Self {
            group,
            y: bytes.to_vec(),
        })
    }

    /// The group this value is in.
    #[must_use]
    pub const fn group(&self) -> Group {
        self.group
    }

    /// The encoding for a `KeyShareEntry`: [`Group::prime_len`] octets, big-endian, zero padded on the left.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.y
    }
}

/// The shared secret `Z`: [`Group::prime_len`] octets, leading zeros kept (RFC 9846 7.4.1). Redacted by `Debug` and
/// overwritten when dropped.
pub struct SharedSecret(Secret<Vec<u8>>);

impl SharedSecret {
    /// The secret octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FFDHE SharedSecret(..)")
    }
}

/// `Z = Y^x mod p` for a validated peer value.
///
/// # Errors
///
/// [`Error::Invalid`] when the key and the peer value are in different groups.
pub fn agree(secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
    if secret.group != peer.group {
        return Err(Error::Invalid("ffdhe groups differ"));
    }
    let p = secret.group.prime();
    let y = Uint::from_be_bytes(&peer.y)?;
    let z = y.mod_exp_secret_block(&secret.exponent(), secret.bits(), &p)?;
    Ok(SharedSecret(z))
}

#[cfg(test)]
mod tests {
    use super::{Group, PublicKey, SecretKey, agree};
    use crate::bignum::Uint;
    use crate::mont::trace;
    use alloc::vec;
    use alloc::vec::Vec;

    fn shapes(n: usize) -> Vec<Vec<u8>> {
        let mut out = vec![
            vec![0u8; n],
            vec![0xffu8; n],
            vec![0xaau8; n],
            vec![0x55u8; n],
        ];
        let mut one = vec![0u8; n];
        one[n - 1] = 1;
        out.push(one);
        let mut scatter = vec![0u8; n];
        for (i, b) in scatter.iter_mut().enumerate() {
            *b = u8::try_from(i * 37 % 251).unwrap();
        }
        out.push(scatter);
        out
    }

    /// The exponentiation of the secret exponent performs the same sequence of Montgomery products and table
    /// selects for every exponent and every peer value: the public value and the shared secret, over exponents of
    /// every shape (all zero octets and all ones included; the top bit is forced), against peers `2`, `p - 2` and a
    /// scatter. The control is the public-exponent `mod_exp`, whose work does depend on the exponent.
    #[test]
    fn secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer() {
        let g = Group::Ffdhe2048;
        let p = g.prime();
        let enc = |u: &Uint| u.to_be_bytes_padded(g.prime_len()).unwrap();
        let peers: Vec<PublicKey> = [
            Uint::from_u64(2),
            p.sub(&Uint::from_u64(2)).unwrap(),
            Uint::from_u64(0xdead_beef_0bad_cafe).shl(1500).unwrap(),
        ]
        .iter()
        .map(|u| PublicKey::from_bytes(g, &enc(u)).unwrap())
        .collect();
        let keys: Vec<SecretKey> = shapes(g.exponent_len())
            .iter()
            .map(|o| SecretKey::from_random_octets(g, o).unwrap())
            .collect();
        let (ref_pub, _) = trace::of(|| keys[0].public_key());
        let (ref_agree, _) = trace::of(|| agree(&keys[0], &peers[0]).unwrap());
        assert!(
            ref_pub.0 > 200 && ref_agree.0 > 200,
            "the trace must see the ladder"
        );
        // The ladder walks the exponent width (232 bits), not the width of p (2048): far fewer products.
        let (full, _) = trace::of(|| {
            Uint::from_u64(2)
                .mod_exp_secret(&Uint::from_u64(3), &p)
                .unwrap()
        });
        assert!(ref_pub.0 * 4 < full.0, "{ref_pub:?} against {full:?}");
        for k in &keys {
            let (t, _) = trace::of(|| k.public_key());
            assert_eq!(t, ref_pub, "public_key");
            for q in &peers {
                let (t, _) = trace::of(|| agree(k, q).unwrap());
                assert_eq!(t, ref_agree, "agree");
            }
        }
        let b = Uint::from_u64(3);
        let (lo, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0x1_0001), &p).unwrap());
        let (hi, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0xffff_ffff), &p).unwrap());
        assert_ne!(lo, hi, "control");
    }
}
