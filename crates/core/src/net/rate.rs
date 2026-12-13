//! Pure: token bucket rate limiting and a sliding window rate meter, with time passed in.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

/// A token bucket holding up to one second of tokens. Rate 0 means unlimited.
///
/// Tokens are kept in milli bytes so that frequent small refills lose nothing to rounding.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate: u64,
    /// Milli bytes available. May go negative after a take larger than the burst.
    tokens: i128,
    last_ms: u64,
}

impl TokenBucket {
    /// A bucket for `rate_bytes_per_sec` (0 = unlimited), starting full.
    pub fn new(rate_bytes_per_sec: u64, now_ms: u64) -> Self {
        Self {
            rate: rate_bytes_per_sec,
            tokens: capacity(rate_bytes_per_sec),
            last_ms: now_ms,
        }
    }

    /// The configured rate in bytes per second (0 = unlimited).
    pub fn rate(&self) -> u64 {
        self.rate
    }

    /// Change the rate. Tokens earned so far are kept, capped at the new burst.
    pub fn set_rate(&mut self, rate: u64, now_ms: u64) {
        let was_unlimited = self.rate == 0;
        self.refill(now_ms);
        self.rate = rate;
        let cap = capacity(rate);
        if was_unlimited || self.tokens > cap {
            self.tokens = cap;
        }
    }

    /// Take `n` bytes now, or return how many milliseconds to wait before trying again.
    ///
    /// A request larger than one second of tokens is allowed once the bucket is full; the
    /// bucket then goes into debt, so the long run average still matches the rate.
    pub fn try_take(&mut self, n: u64, now_ms: u64) -> Result<(), u64> {
        if self.rate == 0 {
            return Ok(());
        }
        self.refill(now_ms);
        let want = i128::from(n).saturating_mul(1000);
        let need = want.min(capacity(self.rate));
        if self.tokens >= need {
            self.tokens = self.tokens.saturating_sub(want);
            return Ok(());
        }
        let missing = need.saturating_sub(self.tokens);
        let rate = i128::from(self.rate);
        // missing milli bytes at `rate` bytes per second is missing / rate ms, rounded up.
        let wait = missing.saturating_add(rate.saturating_sub(1)) / rate;
        Err(u64::try_from(wait.max(1)).unwrap_or(u64::MAX))
    }

    fn refill(&mut self, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        if self.rate == 0 {
            return;
        }
        let earned = i128::from(elapsed).saturating_mul(i128::from(self.rate));
        self.tokens = self.tokens.saturating_add(earned).min(capacity(self.rate));
    }
}

fn capacity(rate: u64) -> i128 {
    i128::from(rate).saturating_mul(1000)
}

/// Number of one second buckets in the [`RateMeter`] window.
const WINDOW_SECS: usize = 5;

/// Bytes per second over a sliding window of five one second buckets.
#[derive(Debug, Clone, Default)]
pub struct RateMeter {
    /// (second number, bytes in that second); slot is `second % WINDOW_SECS`.
    buckets: [(u64, u64); WINDOW_SECS],
    /// Millisecond of the first record, the start of the measurement.
    start_ms: Option<u64>,
    total: u64,
}

impl RateMeter {
    /// An empty meter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `bytes` transferred at `now_ms`.
    pub fn record(&mut self, bytes: u64, now_ms: u64) {
        let sec = now_ms / 1000;
        let start = *self.start_ms.get_or_insert(now_ms);
        if now_ms < start {
            self.start_ms = Some(now_ms);
        }
        self.total = self.total.saturating_add(bytes);
        let slot = usize::try_from(sec % WINDOW_SECS as u64).unwrap_or(0);
        if let Some(bucket) = self.buckets.get_mut(slot) {
            if bucket.0 == sec {
                bucket.1 = bucket.1.saturating_add(bytes);
            } else if bucket.0 < sec || bucket.1 == 0 {
                *bucket = (sec, bytes);
            }
            // A record for a second older than the slot holds is too old to count.
        }
    }

    /// Average bytes per second over the window ending at `now_ms`.
    pub fn rate(&self, now_ms: u64) -> u64 {
        let Some(start) = self.start_ms else {
            return 0;
        };
        let sec = now_ms / 1000;
        let oldest = sec.saturating_sub(WINDOW_SECS as u64 - 1);
        let sum: u64 = self
            .buckets
            .iter()
            .filter(|(s, _)| *s >= oldest && *s <= sec)
            .map(|(_, b)| *b)
            .fold(0u64, u64::saturating_add);
        // The window is the current partial second plus the full seconds before it,
        // shortened while the meter is younger than that, and never under one second.
        let window = (WINDOW_SECS as u64 - 1) * 1000 + now_ms % 1000;
        let age = now_ms.saturating_sub(start - start % 1000);
        let span = window.min(age).max(1000);
        u64::try_from(u128::from(sum) * 1000 / u128::from(span)).unwrap_or(u64::MAX)
    }

    /// All bytes ever recorded.
    pub fn total(&self) -> u64 {
        self.total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_never_waits() {
        let mut b = TokenBucket::new(0, 0);
        for i in 0..1000 {
            assert_eq!(b.try_take(1 << 30, i), Ok(()));
        }
    }

    #[test]
    fn bucket_table() {
        // (rate, takes as (now_ms, n, expected))
        type Case = (u64, &'static [(u64, u64, Result<(), u64>)]);
        let cases: &[Case] = &[
            // full burst then empty: 1000 more bytes need one second
            (
                1000,
                &[
                    (0, 1000, Ok(())),
                    (0, 1000, Err(1000)),
                    (500, 1000, Err(500)),
                    (1000, 1000, Ok(())),
                ],
            ),
            // small takes
            (
                1000,
                &[
                    (0, 600, Ok(())),
                    (0, 400, Ok(())),
                    (0, 1, Err(1)),
                    (1, 1, Ok(())),
                ],
            ),
            // refill caps at one second
            (
                100,
                &[
                    (0, 100, Ok(())),
                    (10_000, 100, Ok(())),
                    (10_000, 1, Err(10)),
                ],
            ),
            // oversized take allowed when full, leaves debt
            (
                1000,
                &[(0, 3000, Ok(())), (0, 1, Err(2001)), (2001, 1, Ok(()))],
            ),
            // oversized take waits until full
            (
                1000,
                &[(0, 500, Ok(())), (0, 3000, Err(500)), (500, 3000, Ok(()))],
            ),
            // clock going backwards does not mint tokens
            (
                1000,
                &[(5000, 1000, Ok(())), (4000, 1, Err(1)), (5001, 1, Ok(()))],
            ),
        ];
        for (rate, steps) in cases {
            let mut b = TokenBucket::new(*rate, 0);
            for (i, (now, n, want)) in steps.iter().enumerate() {
                assert_eq!(b.try_take(*n, *now), *want, "rate {rate} step {i}");
            }
        }
    }

    #[test]
    fn long_run_average_matches_rate() {
        for rate in [1000u64, 16_384, 1_000_000] {
            let mut b = TokenBucket::new(rate, 0);
            let mut now = 0u64;
            let mut sent = 0u64;
            while now < 20_000 {
                match b.try_take(16_384, now) {
                    Ok(()) => sent += 16_384,
                    Err(w) => now += w,
                }
            }
            // 20 s at rate, plus the initial burst, plus at most one block over
            let max = rate * 21 + 16_384;
            assert!(sent <= max, "rate {rate}: sent {sent} > {max}");
            assert!(sent >= rate * 19, "rate {rate}: sent {sent} too low");
        }
    }

    #[test]
    fn set_rate_changes() {
        let mut b = TokenBucket::new(1000, 0);
        assert_eq!(b.try_take(1000, 0), Ok(()));
        b.set_rate(0, 0);
        assert_eq!(b.try_take(1 << 40, 0), Ok(()));
        b.set_rate(10, 0);
        assert_eq!(b.try_take(10, 0), Ok(()));
        assert_eq!(b.try_take(10, 0), Err(1000));
        b.set_rate(100_000, 0);
        assert_eq!(b.try_take(10, 10), Ok(()));
    }

    #[test]
    fn meter_steady_rate() {
        let mut m = RateMeter::new();
        assert_eq!(m.rate(0), 0);
        for t in 0..20_000u64 {
            if t % 100 == 0 {
                m.record(100, t);
            }
        }
        let r = m.rate(19_999);
        assert!((950..=1050).contains(&r), "rate {r}");
        assert_eq!(m.total(), 20_000);
    }

    #[test]
    fn meter_young_and_decay() {
        let mut m = RateMeter::new();
        m.record(5000, 0);
        assert_eq!(m.rate(0), 5000);
        assert_eq!(m.rate(500), 5000);
        m.record(5000, 1500);
        let r = m.rate(1999);
        assert!((4990..=5010).contains(&r), "rate {r}");
        // after the window the data is gone
        assert_eq!(m.rate(7000), 0);
    }
}
