//! Makes an RSA key for tests, so that no key is in the repository. `ring` cannot
//! make RSA keys. Not for real keys: the arithmetic leaks timing.

use std::sync::OnceLock;

use ring::rand::{SecureRandom as _, SystemRandom};

/// A 1024-bit number, least significant limb first.
type Prime = [u64; 16];

const E: u64 = 65_537;

/// A 2048-bit key as GitHub writes it: PKCS#1 in PEM.
pub(super) fn pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        let base64 = super::base64url(&der()).replace('-', "+").replace('_', "/");
        let mut text = "-----BEGIN RSA PRIVATE KEY-----\n".to_string();
        for at in (0..base64.len()).step_by(64) {
            text.push_str(&base64[at..base64.len().min(at + 64)]);
            text.push('\n');
        }
        text + "-----END RSA PRIVATE KEY-----\n"
    })
}

fn der() -> Vec<u8> {
    let mut primes = [prime(), prime()];
    primes.sort_by(|a, b| b.iter().rev().cmp(a.iter().rev()));
    let [p, q] = primes;
    let [mut p1, mut q1] = primes;
    p1[0] -= 1;
    q1[0] -= 1;
    let mut fields = vec![0x02, 0x01, 0x00];
    for number in [
        &multiply(&p, &q)[..],
        &[E],
        &inverse_of_e(&multiply(&p1, &q1)),
        &p,
        &q,
        &inverse_of_e(&p1),
        &inverse_of_e(&q1),
        &Montgomery::new(p).inverse(&q),
    ] {
        let mut bytes: Vec<u8> = number
            .iter()
            .rev()
            .flat_map(|limb| limb.to_be_bytes())
            .collect();
        let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
        bytes.drain(..zeros);
        if bytes[0] >= 0x80 {
            bytes.insert(0, 0);
        }
        element(&mut fields, 0x02, &bytes);
    }
    let mut der = Vec::new();
    element(&mut der, 0x30, &fields);
    der
}

fn element(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    match content.len() {
        len @ 0..=127 => out.push(len as u8),
        len @ 128..=255 => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend(content);
}

fn prime() -> Prime {
    let random = SystemRandom::new();
    loop {
        let mut bytes = [0; 128];
        random.fill(&mut bytes).expect("random bytes");
        let mut n: Prime =
            std::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..][..8].try_into().expect("8")));
        n[0] |= 1;
        // The product of two such numbers always has 2048 bits.
        n[15] |= 3 << 62;
        let has_small_factor = (3..2000).step_by(2).any(|d| remainder(&n, d) == 0);
        if !has_small_factor && remainder(&n, E) != 1 && Montgomery::new(n).passes_fermat() {
            return n;
        }
    }
}

fn remainder(n: &[u64], d: u64) -> u64 {
    n.iter().rev().fold(0, |rest, limb| {
        ((u128::from(rest) << 64 | u128::from(*limb)) % u128::from(d)) as u64
    })
}

fn multiply(a: &Prime, b: &Prime) -> Vec<u64> {
    let mut out = vec![0; 32];
    for i in 0..16 {
        let mut carry = 0;
        for j in 0..16 {
            let sum = u128::from(a[i]) * u128::from(b[j]) + u128::from(out[i + j]) + carry;
            out[i + j] = sum as u64;
            carry = sum >> 64;
        }
        out[i + 16] = carry as u64;
    }
    out
}

/// The `d` with `E * d = 1` modulo `m`: the `k` that makes `k * m + 1` a
/// multiple of `E` is small.
fn inverse_of_e(m: &[u64]) -> Vec<u64> {
    let rest = remainder(m, E);
    let k = (1..E)
        .find(|k| (k * rest + 1).is_multiple_of(E))
        .expect("no common factor");
    let mut carry = 1;
    let mut out: Vec<u64> = Vec::new();
    for limb in m {
        let sum = u128::from(*limb) * u128::from(k) + carry;
        out.push(sum as u64);
        carry = sum >> 64;
    }
    out.push(carry as u64);
    let mut rest = 0;
    for limb in out.iter_mut().rev() {
        let part = rest << 64 | u128::from(*limb);
        *limb = (part / u128::from(E)) as u64;
        rest = part % u128::from(E);
    }
    out
}

/// Arithmetic modulo `n`, on numbers that are multiplied by `2^1024`.
struct Montgomery {
    n: Prime,
    /// `-1 / n` modulo `2^64`.
    factor: u64,
    one: Prime,
}

impl Montgomery {
    fn new(n: Prime) -> Self {
        let mut inverse = 1_u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2_u64.wrapping_sub(n[0].wrapping_mul(inverse)));
        }
        Self {
            n,
            factor: inverse.wrapping_neg(),
            // The top bit of `n` is set, so one subtraction from 2^1024 is enough.
            one: subtract(&[0; 16], &n).0,
        }
    }

    /// Fermat's test to base 2. A random number that passes is prime but for a
    /// negligible chance.
    fn passes_fermat(&self) -> bool {
        let mut exponent = self.n;
        exponent[0] -= 1;
        self.power(&self.double(&self.one), &exponent) == self.one
    }

    /// `1 / a`, for a prime `n` and `a < n`.
    fn inverse(&self, a: &Prime) -> Prime {
        let square = (0..1024).fold(self.one, |x, _| self.double(&x));
        let exponent = subtract(&self.n, &std::array::from_fn(|i| u64::from(i == 0) * 2)).0;
        let inverse = self.power(&self.times(a, &square), &exponent);
        self.times(&inverse, &std::array::from_fn(|i| u64::from(i == 0)))
    }

    fn power(&self, base: &Prime, exponent: &Prime) -> Prime {
        let bits = (0..1024)
            .rev()
            .map(|bit| exponent[bit / 64] >> (bit % 64) & 1);
        bits.fold(self.one, |x, bit| {
            let square = self.times(&x, &x);
            if bit == 1 {
                self.times(&square, base)
            } else {
                square
            }
        })
    }

    fn double(&self, a: &Prime) -> Prime {
        let doubled = std::array::from_fn(|i| a[i] << 1 | if i == 0 { 0 } else { a[i - 1] >> 63 });
        self.reduce(doubled, a[15] >> 63 == 1)
    }

    fn times(&self, a: &Prime, b: &Prime) -> Prime {
        let mut out = [0_u64; 16];
        let mut top = 0_u128;
        for digit in b {
            let mut sum = u128::from(out[0]) + u128::from(a[0]) * u128::from(*digit);
            let m = (sum as u64).wrapping_mul(self.factor);
            let mut low = u128::from(sum as u64) + u128::from(m) * u128::from(self.n[0]);
            for i in 1..16 {
                sum = (sum >> 64) + u128::from(out[i]) + u128::from(a[i]) * u128::from(*digit);
                low = (low >> 64) + u128::from(sum as u64) + u128::from(m) * u128::from(self.n[i]);
                out[i - 1] = low as u64;
            }
            top += (sum >> 64) + (low >> 64);
            out[15] = top as u64;
            top >>= 64;
        }
        self.reduce(out, top != 0)
    }

    fn reduce(&self, a: Prime, overflow: bool) -> Prime {
        match subtract(&a, &self.n) {
            (_, true) if !overflow => a,
            (less, _) => less,
        }
    }
}

/// `a - b`, and whether that is negative.
fn subtract(a: &Prime, b: &Prime) -> (Prime, bool) {
    let mut borrow = false;
    let out = std::array::from_fn(|i| {
        let (less, first) = a[i].overflowing_sub(b[i]);
        let (less, second) = less.overflowing_sub(u64::from(borrow));
        borrow = first || second;
        less
    });
    (out, borrow)
}
