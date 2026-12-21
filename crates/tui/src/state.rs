use netd::ipc::DaemonSnapshot;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Five minutes of one-second snapshots.
pub const HISTORY_CAPACITY: usize = 300;
pub const BASELINE_WINDOW: Duration = Duration::from_secs(300);
pub const GRAPH_POINTS: usize = 120;

#[derive(Clone, Debug)]
pub struct Point {
    pub at: Instant,
    pub snapshot: DaemonSnapshot,
}

/// Fixed-window snapshot history. The oldest point is dropped once full.
#[derive(Clone, Debug)]
pub struct History {
    points: VecDeque<Point>,
    capacity: usize,
}

impl History {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "History capacity must be greater than zero");
        Self {
            points: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, point: Point) {
        if self.points.len() == self.capacity {
            self.points.pop_front();
        }
        self.points.push_back(point);
    }

    pub fn clear(&mut self) {
        self.points.clear();
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    pub fn latest(&self) -> Option<&Point> {
        self.points.back()
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Point> {
        self.points.iter()
    }

    /// Most recent `n` points, oldest first.
    pub fn tail(&self, n: usize) -> impl Iterator<Item = &Point> {
        let skip = self.points.len().saturating_sub(n);
        self.points.iter().skip(skip)
    }

    /// Points inside the trailing `span`, oldest first.
    pub fn window(&self, now: Instant, span: Duration) -> impl Iterator<Item = &Point> {
        let cutoff = now.checked_sub(span);
        self.points
            .iter()
            .filter(move |point| cutoff.is_none_or(|cutoff| point.at >= cutoff))
    }

    /// Mean aggregate metrics over the trailing baseline window, excluding
    /// the newest point so the current value is compared against history.
    pub fn baseline(&self, now: Instant) -> Baseline {
        let points: Vec<&Point> = self.window(now, BASELINE_WINDOW).collect();
        let previous = &points[..points.len().saturating_sub(1)];
        Baseline::mean(previous.iter().copied())
    }

    /// Mean per-target p95 over the trailing baseline window, excluding the
    /// newest point.
    pub fn probe_baseline(&self, now: Instant, target: &str) -> Option<f32> {
        let points: Vec<&Point> = self.window(now, BASELINE_WINDOW).collect();
        let previous = &points[..points.len().saturating_sub(1)];
        let mut sum = 0.0;
        let mut count = 0u32;

        for point in previous {
            if let Some(probe) = point
                .snapshot
                .probes
                .iter()
                .find(|probe| probe.target == target && probe.attempts > 0)
            {
                sum += probe.p95_us as f32;
                count += 1;
            }
        }

        (count > 0).then(|| sum / count as f32)
    }
}

impl Default for History {
    fn default() -> Self {
        Self::new(HISTORY_CAPACITY)
    }
}

/// Rolling baseline for the aggregate metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Baseline {
    pub p50_us: f32,
    pub p95_us: f32,
    pub jitter_us: f32,
    pub loss_pct: f32,
}

impl Baseline {
    pub fn mean<'a>(points: impl Iterator<Item = &'a Point>) -> Self {
        let mut sum = Self::default();
        let mut count = 0u32;

        for point in points {
            sum.p50_us += point.snapshot.p50_us as f32;
            sum.p95_us += point.snapshot.p95_us as f32;
            sum.jitter_us += point.snapshot.jitter_us as f32;
            sum.loss_pct += point.snapshot.loss_pct;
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
        }
    }
}

pub fn delta(current: f32, baseline: f32) -> f32 {
    current - baseline
}

/// Signed delta with a fixed number of decimals, for example `+1.2 ms`.
pub fn format_delta(delta: f32, decimals: usize, unit: &str) -> String {
    let scale = 10f32.powi(decimals as i32);
    let rounded = (delta * scale).round() / scale;

    if rounded == 0.0 {
        return format!("0{unit}");
    }

    let sign = if rounded > 0.0 { '+' } else { '-' };
    format!("{sign}{:.decimals$}{unit}", rounded.abs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netd::ipc::ProbeSnapshot;

    fn snapshot(seq: u64, p50_us: u32, loss_pct: f32) -> DaemonSnapshot {
        DaemonSnapshot {
            p50_us,
            loss_pct,
            seq,
            ..Default::default()
        }
    }

    fn point(at: Instant, snapshot: DaemonSnapshot) -> Point {
        Point { at, snapshot }
    }

    #[test]
    fn empty_history_is_empty() {
        let history = History::new(4);
        assert!(history.is_empty());
        assert_eq!(history.len(), 0);
        assert_eq!(history.baseline(Instant::now()), Baseline::default());
    }

    #[test]
    fn capacity_keeps_only_the_latest_points_in_order() {
        let now = Instant::now();
        let mut history = History::new(3);
        for seq in 0..5 {
            history.push(point(now, snapshot(seq, seq as u32, 0.0)));
        }

        let seqs: Vec<u64> = history.iter().map(|p| p.snapshot.seq).collect();
        assert_eq!(seqs, vec![2, 3, 4]);
        assert_eq!(history.len(), 3);
        assert_eq!(history.latest().unwrap().snapshot.seq, 4);
    }

    #[test]
    fn tail_is_oldest_first_and_clamps_to_length() {
        let now = Instant::now();
        let mut history = History::new(8);
        for seq in 0..4 {
            history.push(point(now, snapshot(seq, 0, 0.0)));
        }

        let all: Vec<u64> = history.tail(10).map(|p| p.snapshot.seq).collect();
        let last_two: Vec<u64> = history.tail(2).map(|p| p.snapshot.seq).collect();
        assert_eq!(all, vec![0, 1, 2, 3]);
        assert_eq!(last_two, vec![2, 3]);
    }

    #[test]
    fn baseline_uses_only_points_inside_the_window() {
        let now = Instant::now();
        let mut history = History::new(8);
        history.push(point(now - Duration::from_secs(400), snapshot(0, 100, 9.0)));
        history.push(point(now - Duration::from_secs(200), snapshot(1, 200, 1.0)));
        history.push(point(now - Duration::from_secs(100), snapshot(2, 400, 0.0)));
        history.push(point(now - Duration::from_secs(10), snapshot(3, 300, 3.0)));

        let baseline = history.baseline(now);
        assert_eq!(baseline.p50_us, 300.0);
        assert_eq!(baseline.loss_pct, 0.5);
    }

    #[test]
    fn baseline_ignores_other_targets_and_unattempted_probes() {
        let now = Instant::now();
        let mut history = History::new(8);
        for (seq, target, attempts, p95) in [
            (0, "1.1.1.1:443", 1, 1000),
            (1, "1.1.1.1:443", 1, 3000),
            (2, "gateway:443", 1, 9000),
            (3, "1.1.1.1:443", 0, 9999),
        ] {
            let mut snap = snapshot(seq, 0, 0.0);
            snap.probes.push(ProbeSnapshot {
                target: target.to_string(),
                attempts,
                p95_us: p95,
                ..Default::default()
            });
            history.push(point(now, snap));
        }

        assert_eq!(history.probe_baseline(now, "1.1.1.1:443"), Some(2000.0));
        assert_eq!(history.probe_baseline(now, "missing"), None);
    }

    #[test]
    fn delta_is_current_minus_baseline() {
        assert_eq!(delta(120.0, 100.0), 20.0);
        assert_eq!(delta(80.0, 100.0), -20.0);
    }

    #[test]
    fn format_delta_keeps_sign_and_rounds() {
        assert_eq!(format_delta(1.234, 1, " ms"), "+1.2 ms");
        assert_eq!(format_delta(-2.06, 1, "%"), "-2.1%");
        assert_eq!(format_delta(0.04, 1, " ms"), "0 ms");
    }
}
