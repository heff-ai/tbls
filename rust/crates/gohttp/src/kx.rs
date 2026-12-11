//! The TLS key exchanges Go 1.27.3's client offers by default (`crypto/tls/defaults.go`,
//! `curvePreferenceOrder` filtered by `defaultCurveEnabled`), in Go's order:
//! X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521.
//!
//! The hybrids follow draft-ietf-tls-ecdhe-mlkem as Go implements them
//! (`crypto/tls/key_schedule.go`): X25519MLKEM768 puts the ML-KEM share first, the two
//! SecP*MLKEM groups put the ECDH share first, and the shared secret is the concatenation in
//! the same order. Like Go, the client sends two key shares: the first preference
//! (X25519MLKEM768) and its X25519 component (rustls' `hybrid_component`). All code is
//! RustCrypto (`ml-kem`, `x25519-dalek`, `p256`, `p384`, `p521`), pure Rust.

use crypto_common::Generate;
use getrandom::rand_core::UnwrapErr;
use ml_kem::kem::{Decapsulate, Kem, KeyExport};
use ml_kem::{MlKem768, MlKem1024};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{NamedGroup, PeerMisbehaved, ProtocolVersion};

/// `tls.X25519MLKEM768`.
pub const X25519_MLKEM768: u16 = 0x11ec;
/// `tls.SecP256r1MLKEM768`.
pub const SECP256R1_MLKEM768: u16 = 0x11eb;
/// `tls.SecP384r1MLKEM1024`.
pub const SECP384R1_MLKEM1024: u16 = 0x11ed;
/// `tls.CurveP521`.
pub const SECP521R1: u16 = 0x0019;

fn bad_share() -> rustls::Error {
    rustls::Error::from(PeerMisbehaved::InvalidKeyShare)
}

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// A classical ECDH key pair (X25519 or a NIST curve, uncompressed points).
enum Ecdh {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::ecdh::EphemeralSecret),
    P384(p384::ecdh::EphemeralSecret),
    P521(p521::ecdh::EphemeralSecret),
}

impl Ecdh {
    fn new(group: NamedGroup) -> Result<(Ecdh, Vec<u8>), rustls::Error> {
        let mut r = rng();
        let gen_err = |_| rustls::Error::General("key generation failed".into());
        Ok(match group {
            NamedGroup::X25519 => {
                let s = x25519_dalek::StaticSecret::random_from_rng(&mut r);
                let p = x25519_dalek::PublicKey::from(&s).as_bytes().to_vec();
                (Ecdh::X25519(s), p)
            }
            NamedGroup::secp256r1 => {
                let s =
                    p256::ecdh::EphemeralSecret::try_generate_from_rng(&mut r).map_err(gen_err)?;
                let p = p256::PublicKey::from(&s).to_sec1_bytes().to_vec();
                (Ecdh::P256(s), p)
            }
            NamedGroup::secp384r1 => {
                let s =
                    p384::ecdh::EphemeralSecret::try_generate_from_rng(&mut r).map_err(gen_err)?;
                let p = p384::PublicKey::from(&s).to_sec1_bytes().to_vec();
                (Ecdh::P384(s), p)
            }
            NamedGroup::secp521r1 => {
                let s =
                    p521::ecdh::EphemeralSecret::try_generate_from_rng(&mut r).map_err(gen_err)?;
                let p = p521::PublicKey::from(&s).to_sec1_bytes().to_vec();
                (Ecdh::P521(s), p)
            }
            _ => return Err(rustls::Error::General("unknown ECDH group".into())),
        })
    }

    /// The share length Go requires (`ecdh.Curve.NewPublicKey`: uncompressed points only).
    fn share_len(&self) -> usize {
        match self {
            Ecdh::X25519(_) => 32,
            Ecdh::P256(_) => 65,
            Ecdh::P384(_) => 97,
            Ecdh::P521(_) => 133,
        }
    }

    fn agree(&self, peer: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        if peer.len() != self.share_len() {
            return Err(bad_share());
        }
        match self {
            Ecdh::X25519(s) => {
                let p: [u8; 32] = peer.try_into().map_err(|_| bad_share())?;
                let ss = s.diffie_hellman(&x25519_dalek::PublicKey::from(p));
                // Go's crypto/ecdh rejects the all-zero X25519 output.
                if ss.as_bytes().iter().all(|&b| b == 0) {
                    return Err(bad_share());
                }
                Ok(ss.as_bytes().to_vec())
            }
            Ecdh::P256(s) => {
                let p = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| bad_share())?;
                Ok(s.diffie_hellman(&p).raw_secret_bytes().to_vec())
            }
            Ecdh::P384(s) => {
                let p = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| bad_share())?;
                Ok(s.diffie_hellman(&p).raw_secret_bytes().to_vec())
            }
            Ecdh::P521(s) => {
                let p = p521::PublicKey::from_sec1_bytes(peer).map_err(|_| bad_share())?;
                Ok(s.diffie_hellman(&p).raw_secret_bytes().to_vec())
            }
        }
    }
}

/// A classical group Go offers that rustls-rustcrypto does not (P-521).
#[derive(Debug)]
pub struct Classical(pub NamedGroup);

struct ClassicalKx {
    group: NamedGroup,
    ecdh: Ecdh,
    public: Vec<u8>,
}

impl SupportedKxGroup for Classical {
    fn name(&self) -> NamedGroup {
        self.0
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let (ecdh, public) = Ecdh::new(self.0)?;
        Ok(Box::new(ClassicalKx {
            group: self.0,
            ecdh,
            public,
        }))
    }
}

impl ActiveKeyExchange for ClassicalKx {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        Ok(SharedSecret::from(self.ecdh.agree(peer)?))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

#[derive(Debug, Clone, Copy)]
enum MlKem {
    K768,
    K1024,
}

enum Dk {
    K768(Box<ml_kem::DecapsulationKey768>),
    K1024(Box<ml_kem::DecapsulationKey1024>),
}

impl Dk {
    fn new(k: MlKem) -> (Dk, Vec<u8>) {
        let mut r = rng();
        match k {
            MlKem::K768 => {
                let (dk, ek) = MlKem768::generate_keypair_from_rng(&mut r);
                (Dk::K768(Box::new(dk)), ek.to_bytes().to_vec())
            }
            MlKem::K1024 => {
                let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut r);
                (Dk::K1024(Box::new(dk)), ek.to_bytes().to_vec())
            }
        }
    }

    fn ct_len(&self) -> usize {
        match self {
            Dk::K768(_) => 1088,
            Dk::K1024(_) => 1568,
        }
    }

    fn decap(&self, ct: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        if ct.len() != self.ct_len() {
            return Err(bad_share());
        }
        match self {
            Dk::K768(dk) => dk
                .decapsulate_slice(ct)
                .map(|k| k.to_vec())
                .map_err(|_| bad_share()),
            Dk::K1024(dk) => dk
                .decapsulate_slice(ct)
                .map(|k| k.to_vec())
                .map_err(|_| bad_share()),
        }
    }
}

/// A hybrid ML-KEM + ECDH group.
#[derive(Debug)]
pub struct Hybrid {
    id: u16,
    kem: MlKem,
    ecdh: NamedGroup,
    /// ML-KEM share first (X25519MLKEM768) or ECDH share first (SecP*MLKEM*).
    kem_first: bool,
}

/// `X25519MLKEM768`.
pub static X25519_MLKEM768_GROUP: Hybrid = Hybrid {
    id: X25519_MLKEM768,
    kem: MlKem::K768,
    ecdh: NamedGroup::X25519,
    kem_first: true,
};
/// `SecP256r1MLKEM768`.
pub static SECP256R1_MLKEM768_GROUP: Hybrid = Hybrid {
    id: SECP256R1_MLKEM768,
    kem: MlKem::K768,
    ecdh: NamedGroup::secp256r1,
    kem_first: false,
};
/// `SecP384r1MLKEM1024`.
pub static SECP384R1_MLKEM1024_GROUP: Hybrid = Hybrid {
    id: SECP384R1_MLKEM1024,
    kem: MlKem::K1024,
    ecdh: NamedGroup::secp384r1,
    kem_first: false,
};
/// `CurveP521`.
pub static P521_GROUP: Classical = Classical(NamedGroup::secp521r1);

struct HybridKx {
    def: &'static Hybrid,
    dk: Dk,
    ecdh: Ecdh,
    ecdh_public_at: (usize, usize),
    share: Vec<u8>,
}

impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.id)
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let def: &'static Hybrid = match self.id {
            X25519_MLKEM768 => &X25519_MLKEM768_GROUP,
            SECP256R1_MLKEM768 => &SECP256R1_MLKEM768_GROUP,
            _ => &SECP384R1_MLKEM1024_GROUP,
        };
        let (dk, ek) = Dk::new(self.kem);
        let (ecdh, epub) = Ecdh::new(self.ecdh)?;
        let mut share = Vec::with_capacity(ek.len() + epub.len());
        let ecdh_public_at = if self.kem_first {
            share.extend_from_slice(&ek);
            share.extend_from_slice(&epub);
            (ek.len(), ek.len() + epub.len())
        } else {
            share.extend_from_slice(&epub);
            share.extend_from_slice(&ek);
            (0, epub.len())
        };
        Ok(Box::new(HybridKx {
            def,
            dk,
            ecdh,
            ecdh_public_at,
            share,
        }))
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        // isTLS13OnlyKeyExchange
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for HybridKx {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let ct_len = self.dk.ct_len();
        let e_len = self.ecdh.share_len();
        if peer.len() != ct_len + e_len {
            return Err(bad_share());
        }
        let (ct, epeer) = if self.def.kem_first {
            peer.split_at(ct_len)
        } else {
            let (e, c) = peer.split_at(e_len);
            (c, e)
        };
        let k = self.dk.decap(ct)?;
        let e = self.ecdh.agree(epeer)?;
        let mut secret = Vec::with_capacity(k.len() + e.len());
        if self.def.kem_first {
            secret.extend_from_slice(&k);
            secret.extend_from_slice(&e);
        } else {
            secret.extend_from_slice(&e);
            secret.extend_from_slice(&k);
        }
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        // Go sends a separate classical share only for X25519MLKEM768 (its fallback X25519
        // is in the supported list); the SecP* hybrids are never first in Go's order.
        if self.def.id != X25519_MLKEM768 {
            return None;
        }
        let (a, b) = self.ecdh_public_at;
        Some((self.def.ecdh, self.share.get(a..b)?))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        Ok(SharedSecret::from(self.ecdh.agree(peer)?))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(self.def.id)
    }
}

/// Go 1.27.3's default key exchanges in preference order, for a rustls provider
/// (`defaultCurveEnabled` with `GODEBUG` unset: `tlsmlkem=0` and `tlssecpmlkem=0`, which
/// would drop the post-quantum hybrids, are ignored, D6).
pub fn go_default_groups() -> Vec<&'static dyn SupportedKxGroup> {
    let rc = rustls_rustcrypto::provider().kx_groups;
    let find = |g: NamedGroup| rc.iter().copied().find(|k| k.name() == g);
    let mut out: Vec<&'static dyn SupportedKxGroup> = vec![
        &X25519_MLKEM768_GROUP,
        &SECP256R1_MLKEM768_GROUP,
        &SECP384R1_MLKEM1024_GROUP,
    ];
    out.extend(find(NamedGroup::X25519));
    out.extend(find(NamedGroup::secp256r1));
    out.extend(find(NamedGroup::secp384r1));
    out.push(&P521_GROUP);
    out
}

/// The groups Go offers in FIPS 140-3 mode (`GODEBUG=fips140=on|only|debug`): the default
/// list without X25519 (not FIPS-approved), so no X25519 key share either; checked against
/// Go 1.27.3's ClientHello (`fixtures/kx_hello_fips.json`).
pub fn go_fips_groups() -> Vec<&'static dyn SupportedKxGroup> {
    go_default_groups()
        .into_iter()
        .filter(|g| g.name() != NamedGroup::X25519)
        .collect()
}
