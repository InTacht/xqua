use std::sync::{Arc, Mutex};

pub const DEFAULT_SEED_ENV: &str = "XQUA_SIM_SEED";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SimSeed(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseSeedError {
    pub message: String,
}

impl ParseSeedError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ParseSeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseSeedError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidRatioError {
    pub numerator: u64,
    pub denominator: u64,
}

impl std::fmt::Display for InvalidRatioError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid ratio {}/{}", self.numerator, self.denominator)
    }
}

impl std::error::Error for InvalidRatioError {}

impl SimSeed {
    pub fn parse_str(raw: &str) -> Result<Self, ParseSeedError> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(ParseSeedError::new("empty seed"));
        }
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ParseSeedError::new(format!("malformed hex seed `{raw}`")));
            }
            let value = u64::from_str_radix(hex, 16)
                .map_err(|_| ParseSeedError::new(format!("malformed hex seed `{raw}`")))?;
            return Ok(SimSeed(value));
        }
        if !s.chars().all(|c| c.is_ascii_digit()) {
            return Err(ParseSeedError::new(format!(
                "malformed decimal seed `{raw}`"
            )));
        }
        let value = s
            .parse::<u64>()
            .map_err(|_| ParseSeedError::new(format!("malformed decimal seed `{raw}`")))?;
        Ok(SimSeed(value))
    }

    pub fn from_env_or(default: u64) -> Result<Self, ParseSeedError> {
        Self::from_env_var_or(DEFAULT_SEED_ENV, default)
    }

    pub fn from_env_var_or(var: &str, default: u64) -> Result<Self, ParseSeedError> {
        match std::env::var(var) {
            Err(std::env::VarError::NotPresent) => Ok(SimSeed(default)),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(ParseSeedError::new(format!("{var} is not unicode")))
            }
            Ok(raw) => Self::parse_str(&raw),
        }
    }
}

/// SplitMix64 seeder into a 256-bit Xoroshiro256++ state.
/// All-zero state is rejected at construction.
#[derive(Clone, Debug)]
pub struct SimRng {
    s: [u64; 4],
    trace: Option<Arc<Mutex<RngTraceLog>>>,
}

impl SimRng {
    pub fn new(seed: SimSeed) -> Self {
        let mut x = seed.0;
        let rng = Self {
            s: [
                splitmix64(&mut x),
                splitmix64(&mut x),
                splitmix64(&mut x),
                splitmix64(&mut x),
            ],
            trace: None,
        };
        assert!(
            rng.s.iter().any(|word| *word != 0),
            "SimRng all-zero state is forbidden"
        );
        rng
    }

    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.s;
        let result = s[0].wrapping_add(s[3]).rotate_left(23).wrapping_add(s[0]);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        if let Some(trace) = &self.trace {
            trace.lock().expect("rng trace").record_word(result);
        }
        result
    }

    pub fn attach_trace(&mut self, trace: Arc<Mutex<RngTraceLog>>) {
        self.trace = Some(trace);
    }

    pub fn gen_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub fn gen_u128(&mut self) -> u128 {
        u128::from(self.next_u64()) | (u128::from(self.next_u64()) << 64)
    }

    pub fn gen_bool(&mut self) -> bool {
        (self.next_u64() >> 63) != 0
    }

    pub fn try_gen_ratio(
        &mut self,
        numerator: u64,
        denominator: u64,
    ) -> Result<bool, InvalidRatioError> {
        if denominator == 0 || numerator > denominator {
            return Err(InvalidRatioError {
                numerator,
                denominator,
            });
        }
        if numerator == 0 {
            return Ok(false);
        }
        if numerator == denominator {
            return Ok(true);
        }
        Ok(self.next_bounded(denominator) < numerator)
    }

    pub fn gen_ratio(&mut self, numerator: u64, denominator: u64) -> bool {
        self.try_gen_ratio(numerator, denominator)
            .expect("invalid ratio: requires denominator > 0 and numerator <= denominator")
    }

    /// Unbiased Lemire nearly-divisionless range reduction. Panics if `upper_exclusive` is 0.
    pub fn next_bounded(&mut self, upper_exclusive: u64) -> u64 {
        assert!(upper_exclusive > 0, "next_bounded upper must be non-zero");
        let mut x = self.next_u64();
        let mut m = (x as u128).wrapping_mul(upper_exclusive as u128);
        let mut lo = m as u64;
        if lo < upper_exclusive {
            let threshold = upper_exclusive.wrapping_neg() % upper_exclusive;
            while lo < threshold {
                x = self.next_u64();
                m = (x as u128).wrapping_mul(upper_exclusive as u128);
                lo = m as u64;
            }
        }
        (m >> 64) as u64
    }

    /// `ppm` is parts per million. `1_000_000` is always true and `0` is always false.
    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        assert!(ppm <= 1_000_000, "chance_ppm exceeds 1_000_000");
        if ppm == 0 {
            return false;
        }
        if ppm == 1_000_000 {
            return true;
        }
        self.next_bounded(1_000_000) < u64::from(ppm)
    }

    /// Inclusive start, exclusive end. Panics if `range.start >= range.end`.
    pub fn gen_range_u64(&mut self, range: std::ops::Range<u64>) -> u64 {
        assert!(
            range.start < range.end,
            "gen_range_u64 requires start < end"
        );
        range.start + self.next_bounded(range.end - range.start)
    }

    /// Deterministic Fisher-Yates. Empty and single-element slices are unchanged.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_bounded((i + 1) as u64) as usize;
            slice.swap(i, j);
        }
    }

    pub fn choose<'a, T>(&mut self, slice: &'a [T]) -> Option<&'a T> {
        if slice.is_empty() {
            None
        } else {
            Some(&slice[self.next_bounded(slice.len() as u64) as usize])
        }
    }

    pub fn fork(&mut self) -> SimRng {
        let mut child = SimRng::new(SimSeed(self.next_u64()));
        if let Some(trace) = &self.trace {
            child.attach_trace(Arc::clone(trace));
        }
        child
    }

    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut offset = 0;
        while offset < dst.len() {
            let word = self.next_u64().to_le_bytes();
            let n = (dst.len() - offset).min(8);
            dst[offset..offset + n].copy_from_slice(&word[..n]);
            offset += n;
        }
    }
}

pub(crate) fn splitmix64(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

pub(crate) fn splitmix64_hash(mut x: u64) -> u64 {
    splitmix64(&mut x)
}

pub const RNG_TRACE_WORD_CAP: usize = 4_096;
pub const RNG_TRACE_INIT_HASH: u64 = 0x9E37_79B9_7F4A_7C15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RngDivergence {
    pub draw_index: u64,
    pub expected_word: Option<u64>,
    pub observed_word: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RngTraceMode {
    Disabled,
    Record {
        draws: u64,
        rolling_hash: u64,
        first_words: Vec<u64>,
    },
    Verify {
        expected_draws: u64,
        expected_hash: u64,
        expected_first_words: Vec<u64>,
        cursor: u64,
        rolling_hash: u64,
        first_divergence: Option<RngDivergence>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RngTraceLog {
    mode: RngTraceMode,
}

fn mix_trace_word(prev_hash: u64, draw_index: u64, word: u64) -> u64 {
    let mut z = prev_hash.wrapping_add(draw_index.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ word;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl RngTraceLog {
    pub fn disabled() -> Self {
        Self {
            mode: RngTraceMode::Disabled,
        }
    }

    pub fn new_record() -> Self {
        Self {
            mode: RngTraceMode::Record {
                draws: 0,
                rolling_hash: RNG_TRACE_INIT_HASH,
                first_words: Vec::new(),
            },
        }
    }

    pub fn from_mode(mode: RngTraceMode) -> Self {
        Self { mode }
    }

    pub fn into_mode(self) -> RngTraceMode {
        self.mode
    }

    pub fn new_verify_from(recorded: &RngTraceLog) -> Option<Self> {
        match &recorded.mode {
            RngTraceMode::Record {
                draws,
                rolling_hash,
                first_words,
            } => Some(Self {
                mode: RngTraceMode::Verify {
                    expected_draws: *draws,
                    expected_hash: *rolling_hash,
                    expected_first_words: first_words.clone(),
                    cursor: 0,
                    rolling_hash: RNG_TRACE_INIT_HASH,
                    first_divergence: None,
                },
            }),
            RngTraceMode::Disabled | RngTraceMode::Verify { .. } => None,
        }
    }

    pub fn record_word(&mut self, word: u64) {
        match &mut self.mode {
            RngTraceMode::Disabled => {}
            RngTraceMode::Record {
                draws,
                rolling_hash,
                first_words,
            } => {
                let idx = *draws;
                *rolling_hash = mix_trace_word(*rolling_hash, idx, word);
                if first_words.len() < RNG_TRACE_WORD_CAP {
                    first_words.push(word);
                }
                *draws = draws.saturating_add(1);
            }
            RngTraceMode::Verify {
                expected_draws,
                expected_hash: _,
                expected_first_words,
                cursor,
                rolling_hash,
                first_divergence,
            } => {
                let idx = *cursor;
                let next_hash = mix_trace_word(*rolling_hash, idx, word);
                if first_divergence.is_none() {
                    if idx >= *expected_draws {
                        *first_divergence = Some(RngDivergence {
                            draw_index: idx,
                            expected_word: None,
                            observed_word: Some(word),
                        });
                    } else if let Some(&expected) = expected_first_words.get(idx as usize)
                        && expected != word
                    {
                        *first_divergence = Some(RngDivergence {
                            draw_index: idx,
                            expected_word: Some(expected),
                            observed_word: Some(word),
                        });
                    }
                }
                *rolling_hash = next_hash;
                *cursor = cursor.saturating_add(1);
            }
        }
    }

    pub fn finish_verify(&self) -> Result<(), RngDivergence> {
        let RngTraceMode::Verify {
            expected_draws,
            expected_hash,
            expected_first_words,
            cursor,
            rolling_hash,
            first_divergence,
        } = &self.mode
        else {
            return Ok(());
        };
        if let Some(div) = first_divergence {
            return Err(*div);
        }
        if cursor < expected_draws {
            return Err(RngDivergence {
                draw_index: *cursor,
                expected_word: expected_first_words.get(*cursor as usize).copied(),
                observed_word: None,
            });
        }
        if rolling_hash != expected_hash {
            return Err(RngDivergence {
                draw_index: RNG_TRACE_WORD_CAP as u64,
                expected_word: None,
                observed_word: None,
            });
        }
        Ok(())
    }

    pub fn digest_hex(&self) -> String {
        match &self.mode {
            RngTraceMode::Disabled => "0x0000000000000000".to_string(),
            RngTraceMode::Record { rolling_hash, .. }
            | RngTraceMode::Verify { rolling_hash, .. } => {
                format!("0x{rolling_hash:016x}")
            }
        }
    }
}

/// Deterministic child seeds. Index `i` is a pure function of the root seed.
#[derive(Clone, Debug)]
pub struct CampaignSeeds {
    root: SimSeed,
    count: usize,
    next: usize,
}

impl CampaignSeeds {
    pub fn new(root: SimSeed, count: usize) -> Self {
        Self {
            root,
            count,
            next: 0,
        }
    }

    pub fn seed_at(root: SimSeed, index: u64) -> SimSeed {
        SimSeed(mix_seed(root.0, index))
    }
}

impl Iterator for CampaignSeeds {
    type Item = SimSeed;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.count {
            return None;
        }
        let seed = Self::seed_at(self.root, self.next as u64);
        self.next += 1;
        Some(seed)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.count.saturating_sub(self.next);
        (left, Some(left))
    }
}

impl ExactSizeIterator for CampaignSeeds {}

fn mix_seed(root: u64, index: u64) -> u64 {
    let mut z = root
        .wrapping_add(index.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

pub trait EntropySource: Send + Sync + std::fmt::Debug {
    fn next_u64(&self) -> u64;
    fn fill_bytes(&self, dst: &mut [u8]);
}

pub struct OsEntropy {
    #[cfg(unix)]
    file: Mutex<std::fs::File>,
    #[cfg(not(unix))]
    rng: Mutex<SimRng>,
}

impl OsEntropy {
    pub fn new() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            let file = std::fs::File::open("/dev/urandom")?;
            Ok(Self {
                file: Mutex::new(file),
            })
        }
        #[cfg(not(unix))]
        {
            let ticks = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0xA5A5_A5A5_A5A5_A5A5);
            Ok(Self {
                rng: Mutex::new(SimRng::new(SimSeed(ticks ^ 0xD1B5_4A32_D192_ED03))),
            })
        }
    }
}

impl std::fmt::Debug for OsEntropy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OsEntropy")
    }
}

impl EntropySource for OsEntropy {
    fn next_u64(&self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&self, dst: &mut [u8]) {
        #[cfg(unix)]
        {
            use std::io::Read;
            let mut file = self.file.lock().expect("urandom");
            file.read_exact(dst).expect("read /dev/urandom");
        }
        #[cfg(not(unix))]
        {
            self.rng.lock().expect("fallback rng").fill_bytes(dst);
        }
    }
}

#[derive(Debug)]
pub struct SharedSimRng(Mutex<SimRng>);

impl SharedSimRng {
    pub fn new(seed: SimSeed) -> Self {
        Self(Mutex::new(SimRng::new(seed)))
    }
}

impl EntropySource for SharedSimRng {
    fn next_u64(&self) -> u64 {
        self.0.lock().expect("sim rng").next_u64()
    }

    fn fill_bytes(&self, dst: &mut [u8]) {
        self.0.lock().expect("sim rng").fill_bytes(dst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// First eight `SimRng(SimSeed(0))` words. Golden SplitMix64 reference vectors.
    const SEED0_WORDS: [u64; 8] = [
        0x53175D61490B23DF,
        0x61DA6F3DC380D507,
        0x5C0FDF91EC9A7BFC,
        0x02EEBF8C3BBE5E1A,
        0x7ECA04EBAF4A5EEA,
        0x0543C37757F08D9A,
        0xDB7490C75AB5026E,
        0xD87343E6464BC959,
    ];

    /// `CampaignSeeds::new(SimSeed(0x11), 64)`. Golden CampaignSeeds(0x11, 64) reference vectors.
    const CAMPAIGN_0X11: [u64; 64] = [
        0x808475F02EE37363,
        0x6434FF62B4E8EDD1,
        0x540D6C3702D41B8C,
        0x395142CA8EFAF003,
        0x046B1664F61A205E,
        0x14DB9121E4C732EA,
        0x0807A6B4C6FA7404,
        0xA74DB96E1CE9C735,
        0x067C24523A89BD3A,
        0xB57D05B4F3731B20,
        0x41515D2E8802F2A0,
        0x147927E3F3E07AAA,
        0x68CFD3386FE39985,
        0x826229CB0EA73196,
        0xCD16DBB0C9679E35,
        0x09893880FF74F9EA,
        0xFCD07DE551231A0F,
        0x6CB7D6F5A174672B,
        0x2A466B5BFC647EB2,
        0x0E52C527722D1965,
        0xB5E817A845AA74A3,
        0x1EC47E3500D39EE8,
        0x57D50D51C81A3395,
        0xE0912DE0644CC409,
        0x68F4479FCDE2E945,
        0x7BBADB7A7612891B,
        0x7F6550E294003453,
        0xD40FEE7958E469B7,
        0x22D382A73DA887C1,
        0xF30905D066631268,
        0xAA512888D31785B9,
        0x60AB7C2CE3338C1C,
        0x410E6B388D142959,
        0x959AFE480B7651A3,
        0xE029CCDBD7082538,
        0x84055563853E366B,
        0x83E4DB9391530A28,
        0xF3AC69910E57ABDF,
        0x209B43074C44818A,
        0xC22831D5D2AD44F7,
        0xC239673438AAB0EB,
        0x67ABA9896C5F183F,
        0x44A86213E139520D,
        0x03AB18B23106D4AC,
        0xBE3D501D0C4B0278,
        0x4D31C496124E0ED3,
        0xFFABA398F8D8AE46,
        0xCE14D41F0674AC68,
        0x2C5E59FC92494337,
        0xFD6A294D2FC453CB,
        0xCB6480055EF570A3,
        0x1E8844CCF9C484C5,
        0xE7B20BB4ABF3BCDB,
        0x422562598273CF9C,
        0xE722FA69FDC12E56,
        0x0B06D43CB73CB4FA,
        0x85E3E089C765C87D,
        0x2AA8BAD694F3CFB3,
        0x8E42E0D27ECAC284,
        0x7F6C2D4C1A68345E,
        0x5240E8D4D4C9F370,
        0x2D57235501209B9F,
        0x9E3E1C8F1EF83DE3,
        0x358BF168BF445998,
    ];

    #[test]
    fn parse_seed_accepts_hex_and_decimal_and_rejects_garbage() {
        assert_eq!(SimSeed::parse_str("0x10").unwrap(), SimSeed(16));
        assert_eq!(SimSeed::parse_str("0X10").unwrap(), SimSeed(16));
        assert_eq!(SimSeed::parse_str("42").unwrap(), SimSeed(42));
        assert_eq!(SimSeed::parse_str(" 42 ").unwrap(), SimSeed(42));
        assert!(SimSeed::parse_str("").is_err());
        assert!(SimSeed::parse_str("0x").is_err());
        assert!(SimSeed::parse_str("nope").is_err());
        assert!(SimSeed::parse_str("-1").is_err());
    }

    #[test]
    fn from_env_or_delegates_to_default_var() {
        assert_eq!(
            SimSeed::from_env_or(1),
            SimSeed::from_env_var_or(DEFAULT_SEED_ENV, 1)
        );
        assert_eq!(
            SimSeed::from_env_var_or("XQUA_SIM_SEED_UNSET_FOR_TEST", 9).unwrap(),
            SimSeed(9)
        );
    }

    #[test]
    fn sim_rng_seed_zero_matches_reference_vectors() {
        let mut rng = SimRng::new(SimSeed(0));
        let words: Vec<u64> = (0..8).map(|_| rng.next_u64()).collect();
        assert_eq!(words.as_slice(), SEED0_WORDS);
    }

    #[test]
    fn sim_rng_is_deterministic_and_rejects_zero_bound() {
        let mut a = SimRng::new(SimSeed(0));
        let mut b = SimRng::new(SimSeed(0));
        let seq_a: Vec<u64> = (0..8).map(|_| a.next_u64()).collect();
        let seq_b: Vec<u64> = (0..8).map(|_| b.next_u64()).collect();
        assert_eq!(seq_a, seq_b);
        assert!(seq_a.iter().any(|v| *v != 0));
        let mut rng = SimRng::new(SimSeed(7));
        assert!(!rng.chance_ppm(0));
        assert!(rng.chance_ppm(1_000_000));
        let mut seen = [0u64; 4];
        for _ in 0..400 {
            let n = rng.next_bounded(4);
            assert!(n < 4);
            seen[n as usize] += 1;
        }
        assert!(seen.iter().all(|c| *c > 0));
        let forked = rng.fork();
        assert_ne!(forked.s, rng.s);
        let mut bytes = [0u8; 3];
        rng.fill_bytes(&mut bytes);
        let shared = SharedSimRng::new(SimSeed(3));
        let _ = shared.next_u64();
    }

    #[test]
    #[should_panic(expected = "next_bounded upper must be non-zero")]
    fn next_bounded_rejects_zero() {
        let mut rng = SimRng::new(SimSeed(1));
        let _ = rng.next_bounded(0);
    }

    #[test]
    fn campaign_seeds_match_reference_vectors_and_seed_at() {
        let root = SimSeed(0x11);
        let seeds: Vec<SimSeed> = CampaignSeeds::new(root, 64).collect();
        assert_eq!(seeds.len(), 64);
        for (index, seed) in seeds.iter().enumerate() {
            assert_eq!(seed.0, CAMPAIGN_0X11[index]);
            assert_eq!(*seed, CampaignSeeds::seed_at(root, index as u64));
        }
        let mut uniq = seeds.clone();
        uniq.sort_by_key(|seed| seed.0);
        uniq.dedup();
        assert_eq!(uniq.len(), 64);
        assert_eq!(CampaignSeeds::new(root, 0).count(), 0);
    }

    #[test]
    fn gen_range_shuffle_and_choose_are_deterministic() {
        let mut a = SimRng::new(SimSeed(0));
        let mut b = SimRng::new(SimSeed(0));
        assert_eq!(a.gen_range_u64(5..6), 5);
        assert_eq!(b.gen_range_u64(5..6), 5);
        let span_a: Vec<u64> = (0..8).map(|_| a.gen_range_u64(10..20)).collect();
        let span_b: Vec<u64> = (0..8).map(|_| b.gen_range_u64(10..20)).collect();
        assert_eq!(span_a, span_b);
        assert!(span_a.iter().all(|n| (10..20).contains(n)));

        let mut left = vec![0u8, 1, 2, 3, 4, 5, 6, 7];
        let mut right = left.clone();
        a.shuffle(&mut left);
        b.shuffle(&mut right);
        assert_eq!(left, right);
        let mut sorted = left.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, vec![0, 1, 2, 3, 4, 5, 6, 7]);

        let mut one = [9u8];
        a.shuffle(&mut one);
        b.shuffle(&mut [9u8]);
        assert_eq!(one, [9]);
        let mut empty: [u8; 0] = [];
        a.shuffle(&mut empty);
        assert!(empty.is_empty());

        assert_eq!(a.choose(&one), Some(&9));
        assert_eq!(b.choose(&[9u8]), Some(&9));
        assert_eq!(a.choose(&empty), None);
        let picked_a = a.choose(&left).copied();
        let picked_b = b.choose(&right).copied();
        assert_eq!(picked_a, picked_b);
        assert!(picked_a.is_some());
    }

    #[test]
    #[should_panic(expected = "gen_range_u64 requires start < end")]
    fn gen_range_u64_rejects_empty_span() {
        let mut rng = SimRng::new(SimSeed(1));
        let _ = rng.gen_range_u64(4..4);
    }

    #[test]
    fn ratio_draws_reject_illegal_bounds_and_skip_the_stream_on_extremes() {
        let mut rng = SimRng::new(SimSeed(4));
        let err = rng.try_gen_ratio(1, 0).unwrap_err();
        assert_eq!(err.denominator, 0);
        assert!(rng.try_gen_ratio(3, 2).is_err());
        let mut untouched = SimRng::new(SimSeed(4));
        assert!(!rng.try_gen_ratio(0, 5).unwrap());
        assert!(rng.try_gen_ratio(5, 5).unwrap());
        assert_eq!(rng.next_u64(), untouched.next_u64());
        assert!(rng.gen_ratio(1, 1));
        let _ = rng.gen_u32();
        let _ = rng.gen_u128();
        let _ = rng.gen_bool();
    }

    #[test]
    #[should_panic(
        expected = "invalid ratio: requires denominator > 0 and numerator <= denominator"
    )]
    fn gen_ratio_panics_on_zero_denominator() {
        let mut rng = SimRng::new(SimSeed(1));
        let _ = rng.gen_ratio(1, 0);
    }

    #[test]
    fn rng_trace_pinpoints_word_hash_extra_and_missing_draws() {
        let mut recorded = RngTraceLog::new_record();
        recorded.record_word(1);
        recorded.record_word(2);
        recorded.record_word(3);
        let mut drifted = RngTraceLog::new_verify_from(&recorded).unwrap();
        drifted.record_word(1);
        drifted.record_word(9);
        let err = drifted.finish_verify().unwrap_err();
        assert_eq!(err.draw_index, 1);
        assert_eq!(err.expected_word, Some(2));
        assert_eq!(err.observed_word, Some(9));

        let mut extra = RngTraceLog::new_verify_from(&recorded).unwrap();
        extra.record_word(1);
        extra.record_word(2);
        extra.record_word(3);
        extra.record_word(4);
        let err = extra.finish_verify().unwrap_err();
        assert_eq!(err.draw_index, 3);
        assert_eq!(err.expected_word, None);
        assert_eq!(err.observed_word, Some(4));

        let mut missing = RngTraceLog::new_verify_from(&recorded).unwrap();
        missing.record_word(1);
        missing.record_word(2);
        let err = missing.finish_verify().unwrap_err();
        assert_eq!(err.draw_index, 2);
        assert_eq!(err.expected_word, Some(3));
        assert_eq!(err.observed_word, None);

        let mut long = RngTraceLog::new_record();
        for word in 0..4_097u64 {
            long.record_word(word);
        }
        let mut hashed = RngTraceLog::new_verify_from(&long).unwrap();
        for word in 0..4_096u64 {
            hashed.record_word(word);
        }
        hashed.record_word(999);
        let err = hashed.finish_verify().unwrap_err();
        assert_eq!(err.draw_index, RNG_TRACE_WORD_CAP as u64);
        assert_eq!(err.expected_word, None);
        assert_eq!(err.observed_word, None);

        assert!(RngTraceLog::new_verify_from(&RngTraceLog::disabled()).is_none());
        assert!(RngTraceLog::new_verify_from(&hashed).is_none());
        assert_eq!(RngTraceLog::disabled().digest_hex(), "0x0000000000000000");

        let mut traced = SimRng::new(SimSeed(0));
        let log = Arc::new(Mutex::new(RngTraceLog::new_record()));
        traced.attach_trace(Arc::clone(&log));
        let words: Vec<u64> = (0..8).map(|_| traced.next_u64()).collect();
        assert_eq!(words.as_slice(), SEED0_WORDS);
        assert_eq!(
            log.lock().expect("trace").digest_hex(),
            RngTraceLog::from_mode({
                let mut fresh = RngTraceLog::new_record();
                for word in SEED0_WORDS {
                    fresh.record_word(word);
                }
                fresh.into_mode()
            })
            .digest_hex()
        );
    }
}
