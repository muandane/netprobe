//! Advisory ranking of probe targets and DNS resolvers.

use crate::target::{TargetId, TargetStats};

/// Lexicographic penalty. Loss is compared first, then jitter, then p95.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Score {
    /// Loss in basis points, so the first comparison is exact.
    pub loss_bp: u32,
    pub jitter_us: u32,
    pub p95_us: u32,
}

impl Score {
    pub fn from_stats(stats: &TargetStats) -> Self {
        Self {
            loss_bp: (stats.loss_pct.max(0.0) * 100.0).round() as u32,
            jitter_us: stats.jitter_us,
            p95_us: stats.p95_us,
        }
    }
}

impl Ord for Score {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.loss_bp
            .cmp(&other.loss_bp)
            .then(self.jitter_us.cmp(&other.jitter_us))
            .then(self.p95_us.cmp(&other.p95_us))
    }
}

impl PartialOrd for Score {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RankedTarget {
    pub id: TargetId,
    pub score: Score,
    pub stats: TargetStats,
}

/// Best first. Ties fall back to the target identity for stable output.
pub fn rank(targets: impl IntoIterator<Item = (TargetId, TargetStats)>) -> Vec<RankedTarget> {
    let mut ranked: Vec<RankedTarget> = targets
        .into_iter()
        .map(|(id, stats)| RankedTarget {
            score: Score::from_stats(&stats),
            id,
            stats,
        })
        .collect();

    ranked.sort_by(|a, b| a.score.cmp(&b.score).then(a.id.cmp(&b.id)));
    ranked
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ResolverCandidate {
    pub label: String,
    pub protocol: String,
    pub p95_us: u32,
    pub consistency_pct: f32,
}

impl ResolverCandidate {
    /// Inconsistency in basis points, then answer time.
    pub fn score(&self) -> (u32, u32) {
        let inconsistency = ((100.0 - self.consistency_pct.clamp(0.0, 100.0)) * 100.0).round();
        (inconsistency as u32, self.p95_us)
    }
}

/// Most consistent resolver first, then the fastest.
pub fn rank_resolvers(
    candidates: impl IntoIterator<Item = ResolverCandidate>,
) -> Vec<ResolverCandidate> {
    let mut ranked: Vec<ResolverCandidate> = candidates.into_iter().collect();
    ranked.sort_by(|a, b| a.score().cmp(&b.score()).then(a.label.cmp(&b.label)));
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(loss_pct: f32, jitter_us: u32, p95_us: u32) -> TargetStats {
        TargetStats {
            loss_pct,
            jitter_us,
            p95_us,
            ..Default::default()
        }
    }

    #[test]
    fn loss_outranks_jitter_and_p95() {
        let ranked = rank([
            (TargetId::primary(), stats(1.0, 0, 1)),
            (TargetId::cloudflare(), stats(0.0, 9_000, 9_000)),
        ]);
        assert_eq!(ranked[0].id, TargetId::cloudflare());
    }

    #[test]
    fn jitter_outranks_p95_when_loss_ties() {
        let ranked = rank([
            (TargetId::primary(), stats(0.0, 10, 1)),
            (TargetId::cloudflare(), stats(0.0, 5, 500)),
        ]);
        assert_eq!(ranked[0].id, TargetId::cloudflare());
        assert_eq!(ranked[0].score.jitter_us, 5);
    }

    #[test]
    fn p95_breaks_the_final_tie() {
        let ranked = rank([
            (TargetId::primary(), stats(0.0, 10, 300)),
            (TargetId::cloudflare(), stats(0.0, 10, 200)),
        ]);
        assert_eq!(ranked[0].id, TargetId::cloudflare());
    }

    #[test]
    fn resolvers_rank_consistency_before_speed() {
        let ranked = rank_resolvers([
            ResolverCandidate {
                label: "fast-flaky".to_string(),
                protocol: "udp".to_string(),
                p95_us: 5_000,
                consistency_pct: 80.0,
            },
            ResolverCandidate {
                label: "slow-stable".to_string(),
                protocol: "udp".to_string(),
                p95_us: 20_000,
                consistency_pct: 100.0,
            },
        ]);
        assert_eq!(ranked[0].label, "slow-stable");
    }
}
