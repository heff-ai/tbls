//! Randomness: gosnowflake's `NewUUID` (crypto/rand) and the `math/rand` draws of its
//! retry back-off.

use std::sync::Mutex;

/// `crypto/rand.Read`.
pub fn random_bytes(buf: &mut [u8]) {
    if getrandom::getrandom(buf).is_err() {
        // Go logs a warning and keeps the zero bytes.
        buf.iter_mut().for_each(|b| *b = 0);
    }
}

/// gosnowflake `NewUUID().String()`.
pub fn new_uuid() -> String {
    let mut u = [0u8; 16];
    random_bytes(&mut u);
    u[8] = (u[8] | 0x40) & 0x7f;
    u[6] = (u[6] & 0x0f) | (4 << 4);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        hex(&u[0..4]),
        hex(&u[4..6]),
        hex(&u[6..8]),
        hex(&u[8..10]),
        hex(&u[10..16])
    )
}

/// A small PRNG (xorshift64*) seeded from the OS, standing in for `math/rand`'s global
/// source (only the distribution of back-off times matters).
pub struct Rand {
    state: Mutex<u64>,
}

impl Default for Rand {
    fn default() -> Self {
        let mut seed = [0u8; 8];
        random_bytes(&mut seed);
        Rand {
            state: Mutex::new(u64::from_le_bytes(seed) | 1),
        }
    }
}

impl Rand {
    fn next(&self) -> u64 {
        let mut s = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut x = *s;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *s = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// `rand.Float64()`: [0, 1).
    pub fn float64(&self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// `rand.Int63n(n)` for n > 0.
    pub fn int63n(&self, n: i64) -> i64 {
        if n <= 0 {
            return 0;
        }
        ((self.next() >> 1) % (n as u64)) as i64
    }
}
