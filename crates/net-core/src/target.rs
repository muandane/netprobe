//! Per-target telemetry, rolling baselines, and deltas.

use crate::{percentile, RingBuffer, Sample};
use std::collections::VecDeque;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TargetKind {
    Gateway,
    Dns,
    Primary,
    Cloudflare,
    Game,
    Canary,
}

impl TargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Dns => "dns",
            Self::Primary => "primary",
            Self::Cloudflare => "cloudflare",
            Self::Game => "game",
            Self::Canary => "canary",
        }
    }
}

/// Stable identity of one probe target. The label is the address, name, or
/// game process that distinguishes targets of the same kind.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TargetId {
    pub kind: TargetKind,
    pub label: String,
}

impl TargetId {
    pub fn new(kind: TargetKind, label: impl Into<String>) -> Self {
        Self {
            kind,
            label: label.into(),
        }
    }

    pub fn gateway() -> Self {
        Self::new(TargetKind::Gateway, "local")
    }

    pub fn dns(server: impl Into<String>) -> Self {
        Self::new(TargetKind::Dns, server)
    }

    pub fn primary() -> Self {
        Self::new(TargetKind::Primary, "1.1.1.1")
    }

    pub fn cloudflare() -> Self {
        Self::new(TargetKind::Cloudflare, "edge")
    }

    pub fn canary() -> Self {
        Self::new(TargetKind::Canary, "h3")
    }

    pub fn game(process: impl Into<String>) -> Self {
        Self::new(TargetKind::Game, process)
    }

    pub fn kind(&self) -> TargetKind {
        self.kind
    }
}

impl fmt::Display for TargetId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.label.is_empty() {
            formatter.write_str(self.kind.as_str())
        } else {
            write!(formatter, "{}:{}", self.kind.as_str(), self.label)
        }
    }
}

/// Windowed statistics for one target.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TargetStats {
    pub p50_us: u32,
    pub p95_us: u32,
    pub p99_us: u32,
    /// RFC 3550 mean deviation of consecutive RTT deltas.
    pub jitter_us: u32,
    /// Median absolute deviation of consecutive RTT deltas.
    pub jitter_mad_us: u32,
    pub loss_pct: f32,
    pub samples: u32,
    /// Most recent successful RTT.
    pub last_seen_us: Option<u32>,
}

/// Fixed-capacity sample ring plus the derived statistics for one target.
#[derive(Clone, Debug)]
pub struct TargetSeries<const N: usize> {
    ring: RingBuffer<N>,
    last_seen_us: Option<u32>,
}

impl<const N: usize> TargetSeries<N> {
    pub fn new() -> Self {
        Self {
            ring: RingBuffer::new(),
            last_seen_us: None,
        }
    }

    pub fn record(&mut self, sample: Sample) {
        if let Some(rtt) = sample.rtt_us {
            self.last_seen_us = Some(rtt);
        }
        self.ring.push(sample);
    }

    pub fn stats(&self) -> TargetStats {
        let rtts: Vec<u32> = self
            .ring
            .iter()
            .filter_map(|sample| sample.rtt_us)
            .collect();
        let total = self.ring.len();
        let lost = total - rtts.len();

        let mut sorted = rtts.clone();
        sorted.sort_unstable();

        TargetStats {
            p50_us: percentile(&sorted, 50),
            p95_us: percentile(&sorted, 95),
            p99_us: percentile(&sorted, 99),
            jitter_us: rfc3550_jitter(&rtts),
            jitter_mad_us: jitter_mad(&rtts),
            loss_pct: if total == 0 {
                0.0
            } else {
                lost as f32 / total as f32 * 100.0
            },
            samples: total as u32,
            last_seen_us: self.last_seen_us,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }
}

impl<const N: usize> Default for TargetSeries<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// RFC 3550 interarrival jitter over consecutive RTTs.
pub fn rfc3550_jitter(rtts: &[u32]) -> u32 {
    let mut jitter = 0.0_f64;
    for pair in rtts.windows(2) {
        let difference = pair[1].abs_diff(pair[0]) as f64;
        jitter += (difference - jitter) / 16.0;
    }
    jitter.round() as u32
}

/// Median absolute deviation of consecutive RTT deltas.
pub fn jitter_mad(rtts: &[u32]) -> u32 {
    let deltas: Vec<u32> = rtts
        .windows(2)
        .map(|pair| pair[1].abs_diff(pair[0]))
        .collect();
    if deltas.is_empty() {
        return 0;
    }

    let center = median(&deltas);
    let deviations: Vec<u32> = deltas.iter().map(|delta| delta.abs_diff(center)).collect();
    median(&deviations)
}

fn median(values: &[u32]) -> u32 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        ((sorted[middle - 1] as u64 + sorted[middle] as u64) / 2) as u32
    } else {
        sorted[middle]
    }
}

/// Mean of a set of target statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Baseline {
    pub p50_us: f32,
    pub p95_us: f32,
    pub jitter_us: f32,
    pub loss_pct: f32,
    pub samples: u32,
}

impl Baseline {
    pub fn mean<'a>(stats: impl Iterator<Item = &'a TargetStats>) -> Self {
        let mut sum = Self::default();
        let mut count = 0u32;

        for stats in stats {
            sum.p50_us += stats.p50_us as f32;
            sum.p95_us += stats.p95_us as f32;
            sum.jitter_us += stats.jitter_us as f32;
            sum.loss_pct += stats.loss_pct;
            count += 1;
        }

        if count == 0 {
            return Self::default();
        }

        let count = count as f32;
        Self {
            p50_us: sum.p50_us / count,
            p95_us: sum.p95_us / count,
            jitter_us: sum.jitter_us / count,
            loss_pct: sum.loss_pct / count,
            samples: count as u32,
        }
    }

    /// Compare the current window to this baseline. Lower is better.
    pub fn delta(&self, current: &TargetStats) -> Delta {
        let delta = Delta {
            p50_us: current.p50_us as f32 - self.p50_us,
            p95_us: current.p95_us as f32 - self.p95_us,
            jitter_us: current.jitter_us as f32 - self.jitter_us,
            loss_pct: current.loss_pct - self.loss_pct,
            improved: false,
            regressed: false,
        };

        let regressed =
            delta.loss_pct >= 1.0 || delta.p95_us >= 5_000.0 || delta.jitter_us >= 5_000.0;
        let improved = !regressed
            && (delta.loss_pct <= -1.0 || delta.p95_us <= -5_000.0 || delta.jitter_us <= -5_000.0);

        Delta {
            improved,
            regressed,
            ..delta
        }
    }
}

/// Signed difference from a baseline.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Delta {
    pub p50_us: f32,
    pub p95_us: f32,
    pub jitter_us: f32,
    pub loss_pct: f32,
    pub improved: bool,
    pub regressed: bool,
}

/// Bounded history of per-target statistics for a rolling baseline.
#[derive(Clone, Debug)]
pub struct BaselineWindow<const N: usize> {
    points: VecDeque<TargetStats>,
}

impl<const N: usize> BaselineWindow<N> {
    pub fn new() -> Self {
        assert!(N > 0, "BaselineWindow capacity must be greater than zero");
        Self {
            points: VecDeque::with_capacity(N),
        }
    }

    pub fn push(&mut self, stats: TargetStats) {
        if self.points.len() == N {
            self.points.pop_front();
        }
        self.points.push_back(stats);
    }

    pub fn baseline(&self) -> Baseline {
        Baseline::mean(self.points.iter())
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    pub fn clear(&mut self) {
        self.points.clear();
    }
}

impl<const N: usize> Default for BaselineWindow<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(seq: u64, rtt_us: Option<u32>) -> Sample {
        Sample { seq, rtt_us }
    }

    #[test]
    fn ring_iter_wraps_in_arrival_order() {
        let mut ring = RingBuffer::<3>::new();
        for (seq, rtt) in [(0, 10), (1, 20), (2, 30), (3, 40), (4, 50)] {
            ring.push(sample(seq, Some(rtt)));
        }

        let seen: Vec<u32> = ring.iter().filter_map(|s| s.rtt_us).collect();
        assert_eq!(seen, vec![30, 40, 50]);
    }

    #[test]
    fn target_stats_cover_percentiles_loss_and_last_seen() {
        let mut series = TargetSeries::<8>::new();
        for (seq, rtt) in [
            (0, Some(10_000)),
            (1, Some(20_000)),
            (2, None),
            (3, Some(30_000)),
            (4, Some(40_000)),
        ] {
            series.record(sample(seq, rtt));
        }

        let stats = series.stats();
        assert_eq!(stats.p50_us, 20_000);
        assert_eq!(stats.p95_us, 30_000);
        assert_eq!(stats.p99_us, 30_000);
        assert_eq!(stats.loss_pct, 20.0);
        assert_eq!(stats.samples, 5);
        assert_eq!(stats.last_seen_us, Some(40_000));
    }

    #[test]
    fn target_stats_empty_ring_is_zeroed() {
        let series = TargetSeries::<4>::new();
        assert_eq!(series.stats(), TargetStats::default());
        assert!(series.is_empty());
    }

    #[test]
    fn rfc3550_jitter_matches_the_recurrence() {
        assert_eq!(rfc3550_jitter(&[]), 0);
        assert_eq!(rfc3550_jitter(&[10]), 0);
        assert_eq!(rfc3550_jitter(&[0, 160, 0]), 19);
    }

    #[test]
    fn jitter_mad_uses_the_median_delta() {
        assert_eq!(jitter_mad(&[]), 0);
        assert_eq!(jitter_mad(&[10]), 0);
        // Deltas 10 and 20, median 15. Deviations 5 and 5, MAD 5.
        assert_eq!(jitter_mad(&[10, 20, 40]), 5);
    }

    #[test]
    fn baseline_window_keeps_the_latest_points() {
        let mut window = BaselineWindow::<2>::new();
        window.push(TargetStats {
            p50_us: 100,
            ..Default::default()
        });
        window.push(TargetStats {
            p50_us: 200,
            ..Default::default()
        });
        window.push(TargetStats {
            p50_us: 300,
            ..Default::default()
        });

        assert_eq!(window.len(), 2);
        assert_eq!(window.baseline().p50_us, 250.0);
    }

    #[test]
    fn delta_flags_regression_and_improvement() {
        let baseline = Baseline {
            p50_us: 10_000.0,
            p95_us: 20_000.0,
            jitter_us: 2_000.0,
            loss_pct: 0.0,
            samples: 10,
        };

        let worse = baseline.delta(&TargetStats {
            p95_us: 30_000,
            ..Default::default()
        });
        assert!(worse.regressed);
        assert!(!worse.improved);

        let better = baseline.delta(&TargetStats {
            p95_us: 10_000,
            ..Default::default()
        });
        assert!(better.improved);
        assert!(!better.regressed);

        let flat = baseline.delta(&TargetStats {
            p95_us: 20_000,
            ..Default::default()
        });
        assert!(!flat.improved);
        assert!(!flat.regressed);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn target_id_roundtrips_through_serde() {
        let id = TargetId::game("cs2");
        let json = serde_json::to_string(&id).unwrap();
        let parsed: TargetId = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, id);
    }
}
