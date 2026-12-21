#![forbid(unsafe_code)]
//! Fixed-size network statistics primitives.
//!
//! The ring buffer keeps the most recent samples in a fixed array so a probe
//! loop allocates nothing until a snapshot is requested. Snapshots copy the
//! live samples into a `Vec`, compute jitter in arrival order, sort the
//! samples, and compute percentiles.

use std::time::Duration;

pub mod diagnose;
pub mod redact;
pub mod score;
pub mod target;

pub use diagnose::{
    diagnose, BufferbloatReading, DiagnosisInput, DriftReading, Finding, FindingCode,
    InterfaceReading, Medium, MtuReading, ResolverReading, Severity,
};
pub use redact::{redact, Redaction};
pub use score::{rank, rank_resolvers, RankedTarget, ResolverCandidate, Score};
pub use target::{
    rfc3550_jitter, Baseline, BaselineWindow, Delta, TargetId, TargetKind, TargetSeries,
    TargetStats,
};

/// One probe result. `rtt_us == None` means the probe was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub seq: u64,
    pub rtt_us: Option<u32>,
}

/// Summary of the samples currently held by a [`RingBuffer`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NetStats {
    pub p50_us: u32,
    pub p95_us: u32,
    pub jitter_us: u32,
    pub loss_pct: f32,
}

/// Fixed-capacity ring buffer with no heap churn on writes.
///
/// `N` must be greater than zero. Older samples are overwritten once full.
#[derive(Clone, Debug)]
pub struct RingBuffer<const N: usize> {
    buf: [Option<Sample>; N],
    head: usize,
    len: usize,
}

impl<const N: usize> RingBuffer<N> {
    pub const fn new() -> Self {
        assert!(N > 0, "RingBuffer capacity must be greater than zero");
        Self {
            buf: [None; N],
            head: 0,
            len: 0,
        }
    }

    /// Number of live samples, at most `N`.
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub fn push(&mut self, sample: Sample) {
        self.buf[self.head] = Some(sample);
        self.head = (self.head + 1) % N;
        if self.len < N {
            self.len += 1;
        }
    }

    /// Live samples in arrival order, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Sample> {
        (0..self.len).map(move |i| {
            let index = (self.head + N - self.len + i) % N;
            self.buf[index]
                .as_ref()
                .expect("a live ring slot is filled")
        })
    }

    /// Copy the live samples, measure jitter in arrival order, sort them, and
    /// summarize.
    ///
    /// This is the only allocating operation. The buffer itself is never
    /// resized.
    pub fn snapshot(&self) -> NetStats {
        let mut rtts = Vec::with_capacity(self.len);
        let mut lost = 0usize;

        for i in 0..self.len {
            let idx = (self.head + N - self.len + i) % N;
            match self.buf[idx] {
                Some(Sample {
                    rtt_us: Some(v), ..
                }) => rtts.push(v),
                Some(Sample { rtt_us: None, .. }) => lost += 1,
                None => {}
            }
        }

        let total = rtts.len() + lost;
        // Measure jitter before sorting so differences follow arrival order.
        let jitter_us = rtts
            .windows(2)
            .map(|w| w[1].abs_diff(w[0]))
            .max()
            .unwrap_or(0);
        rtts.sort_unstable();

        let p50_us = percentile(&rtts, 50);
        let p95_us = percentile(&rtts, 95);
        let loss_pct = if total == 0 {
            0.0
        } else {
            (lost as f32 / total as f32) * 100.0
        };

        NetStats {
            p50_us,
            p95_us,
            jitter_us,
            loss_pct,
        }
    }
}

impl<const N: usize> Default for RingBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Percentile at `pct` using the index `(len - 1) * pct / 100` over an
/// already sorted slice.
pub(crate) fn percentile(sorted: &[u32], pct: usize) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let pct = pct.min(100);
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

/// Exponential backoff capped at `base * 64`, plus deterministic per-attempt
/// jitter in the range `0..250 ms`.
///
/// The jitter is stable for a given attempt number, so it decorrelates retries
/// within one sequence. Independent clients that share an attempt sequence get
/// the same jitter; seed the sequence per client if that matters.
pub fn backoff_jitter(attempt: u32, base: Duration) -> Duration {
    let shift = attempt.min(6);
    let cap = base.saturating_mul(1 << shift);
    let jitter_ms = (attempt.wrapping_mul(2_654_435_761) % 250) as u64;
    cap.saturating_add(Duration::from_millis(jitter_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(seq: u64, rtt_us: Option<u32>) -> Sample {
        Sample { seq, rtt_us }
    }

    #[test]
    fn empty_snapshot_is_zeroed() {
        let ring = RingBuffer::<8>::new();
        assert_eq!(ring.snapshot(), NetStats::default());
        assert!(ring.is_empty());
    }

    #[test]
    fn keeps_only_the_latest_samples_in_order() {
        let mut ring = RingBuffer::<3>::new();
        for (seq, rtt) in [(1, 100), (2, 200), (3, 300), (4, 400), (5, 500)] {
            ring.push(sample(seq, Some(rtt)));
        }

        let stats = ring.snapshot();
        assert_eq!(ring.len(), 3);
        assert_eq!(stats.p50_us, 400);
        assert_eq!(stats.p95_us, 400);
        assert_eq!(stats.jitter_us, 100);
        assert_eq!(stats.loss_pct, 0.0);
    }

    #[test]
    fn loss_counts_only_pushed_samples() {
        let mut ring = RingBuffer::<4>::new();
        ring.push(sample(1, Some(10)));
        ring.push(sample(2, None));
        ring.push(sample(3, Some(30)));
        ring.push(sample(4, None));

        let stats = ring.snapshot();
        assert_eq!(stats.p50_us, 10);
        assert_eq!(stats.p95_us, 10);
        assert_eq!(stats.jitter_us, 20);
        assert_eq!(stats.loss_pct, 50.0);
    }

    #[test]
    fn jitter_follows_arrival_order() {
        let mut ring = RingBuffer::<3>::new();
        ring.push(sample(1, Some(10)));
        ring.push(sample(2, Some(100)));
        ring.push(sample(3, Some(20)));

        let stats = ring.snapshot();
        // Arrival order differences are 90 and 80. Sorted order gives 80.
        assert_eq!(stats.jitter_us, 90);
    }

    #[test]
    fn unfilled_slots_do_not_count_as_loss() {
        let mut ring = RingBuffer::<8>::new();
        ring.push(sample(1, Some(42)));

        let stats = ring.snapshot();
        assert_eq!(stats.p50_us, 42);
        assert_eq!(stats.loss_pct, 0.0);
    }

    #[test]
    fn percentile_uses_scaled_index_with_clamping() {
        let values = [10, 20, 30, 40];
        assert_eq!(percentile(&values, 0), 10);
        assert_eq!(percentile(&values, 50), 20);
        assert_eq!(percentile(&values, 95), 30);
        assert_eq!(percentile(&values, 100), 40);
        assert_eq!(percentile(&[], 95), 0);
    }

    #[test]
    fn backoff_grows_to_the_cap_and_adds_bounded_jitter() {
        let base = Duration::from_millis(100);

        let a0 = backoff_jitter(0, base);
        assert_eq!(a0, base);

        for attempt in [1, 2, 6, 7, 100] {
            let cap_ms = 100u64 * (1 << attempt.min(6));
            let delay = backoff_jitter(attempt, base);
            assert!(delay.as_millis() as u64 >= cap_ms);
            assert!((delay.as_millis() as u64) < cap_ms + 250);
        }

        // Same cap, different deterministic jitter.
        assert_ne!(backoff_jitter(6, base), backoff_jitter(7, base));
    }

    #[test]
    fn default_matches_new() {
        let ring: RingBuffer<2> = Default::default();
        assert_eq!(ring.capacity(), 2);
        assert!(ring.is_empty());
    }
}
