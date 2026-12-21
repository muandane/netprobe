//! Daemon-side state: per-target history, resolver racing, A/B runs, and the
//! bounded rollup file.

use net_core::{
    rank_resolvers, Baseline, BaselineWindow, Delta, Redaction, ResolverCandidate, Sample, Score,
    TargetId, TargetKind, TargetSeries, TargetStats,
};
use netd::ipc::{
    DaemonSnapshot, ProbeSnapshot, ResolverSnapshot, TargetSnapshot, TestState, TestStatus,
};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use worker::{consistency_pct, DnsAnswer};

pub const TARGET_WINDOW: usize = 64;
pub const BASELINE_POINTS: usize = 300;
pub const RESOLVER_WINDOW: usize = 16;

pub struct TargetEntry {
    pub id: TargetId,
    pub series: TargetSeries<TARGET_WINDOW>,
    pub baseline: BaselineWindow<BASELINE_POINTS>,
}

#[derive(Default)]
pub struct TargetRegistry {
    entries: Vec<TargetEntry>,
}

impl TargetRegistry {
    pub fn record(&mut self, id: &TargetId, sample: Sample) {
        self.entry(id).series.record(sample);
    }

    fn entry(&mut self, id: &TargetId) -> &mut TargetEntry {
        if let Some(index) = self.entries.iter().position(|entry| &entry.id == id) {
            return &mut self.entries[index];
        }
        self.entries.push(TargetEntry {
            id: id.clone(),
            series: TargetSeries::new(),
            baseline: BaselineWindow::new(),
        });
        self.entries.last_mut().expect("just pushed")
    }

    pub fn stats_pairs(&self) -> Vec<(TargetId, TargetStats)> {
        self.entries
            .iter()
            .map(|entry| (entry.id.clone(), entry.series.stats()))
            .collect()
    }

    /// Best first by the advisory score. Baselines exclude the current point
    /// because they advance after this call.
    pub fn snapshots(&self) -> Vec<TargetSnapshot> {
        let mut snapshots: Vec<TargetSnapshot> = self
            .entries
            .iter()
            .map(|entry| {
                let stats = entry.series.stats();
                let baseline = (!entry.baseline.is_empty()).then(|| entry.baseline.baseline());
                let delta = baseline.map(|baseline| baseline.delta(&stats));
                TargetSnapshot {
                    id: entry.id.clone(),
                    stats,
                    baseline,
                    delta,
                }
            })
            .collect();

        snapshots.sort_by(|a, b| {
            Score::from_stats(&a.stats)
                .cmp(&Score::from_stats(&b.stats))
                .then(a.id.cmp(&b.id))
        });
        snapshots
    }

    pub fn advance_baselines(&mut self) {
        for entry in &mut self.entries {
            entry.baseline.push(entry.series.stats());
        }
    }

    pub fn entries(&self) -> &[TargetEntry] {
        &self.entries
    }
}

/// Compatibility rows for the original aggregate probe table.
pub fn legacy_probe_rows(registry: &TargetRegistry) -> Vec<ProbeSnapshot> {
    [TargetKind::Primary, TargetKind::Gateway, TargetKind::Dns]
        .into_iter()
        .filter_map(|kind| {
            let entry = registry
                .entries()
                .iter()
                .find(|entry| entry.id.kind == kind)?;
            let stats = entry.series.stats();
            Some(ProbeSnapshot {
                kind: kind.as_str().to_string(),
                target: entry.id.label.clone(),
                proto: if kind == TargetKind::Dns {
                    "DNS".to_string()
                } else {
                    "TCP".to_string()
                },
                attempts: stats.samples as u64,
                last_us: stats.last_seen_us,
                p50_us: stats.p50_us,
                p95_us: stats.p95_us,
                loss_pct: stats.loss_pct,
            })
        })
        .collect()
}

struct ResolverEntry {
    label: String,
    protocol: String,
    series: TargetSeries<RESOLVER_WINDOW>,
    samples: u64,
    consistency_pct: f32,
}

#[derive(Default)]
pub struct ResolverTracker {
    entries: Vec<ResolverEntry>,
    reference: Option<Vec<IpAddr>>,
}

impl ResolverTracker {
    pub fn record(&mut self, server: SocketAddr, answer: &DnsAnswer) {
        if self.reference.is_none() && !answer.answers.is_empty() {
            self.reference = Some(answer.answers.clone());
        }
        let consistency = self
            .reference
            .as_ref()
            .map(|reference| consistency_pct(reference, &answer.answers))
            .unwrap_or(100.0);

        let entry = self.entry(server);
        entry.samples += 1;
        let first = entry.series.is_empty();
        entry.series.record(Sample {
            seq: entry.samples,
            rtt_us: Some(answer.elapsed_us),
        });
        entry.consistency_pct = if first {
            consistency
        } else {
            entry.consistency_pct * 0.7 + consistency * 0.3
        };
    }

    pub fn record_loss(&mut self, server: SocketAddr) {
        let entry = self.entry(server);
        entry.samples += 1;
        entry.series.record(Sample {
            seq: entry.samples,
            rtt_us: None,
        });
        entry.consistency_pct *= 0.7;
    }

    fn entry(&mut self, server: SocketAddr) -> &mut ResolverEntry {
        let label = server.to_string();
        if let Some(index) = self.entries.iter().position(|entry| entry.label == label) {
            return &mut self.entries[index];
        }
        self.entries.push(ResolverEntry {
            label,
            protocol: "udp".to_string(),
            series: TargetSeries::new(),
            samples: 0,
            consistency_pct: 100.0,
        });
        self.entries.last_mut().expect("just pushed")
    }

    pub fn candidates(&self) -> Vec<ResolverCandidate> {
        self.entries
            .iter()
            .map(|entry| ResolverCandidate {
                label: entry.label.clone(),
                protocol: entry.protocol.clone(),
                p95_us: entry.series.stats().p95_us,
                consistency_pct: entry.consistency_pct,
            })
            .collect()
    }

    pub fn snapshots(&self) -> Vec<ResolverSnapshot> {
        let ranked = rank_resolvers(self.candidates());
        let best = ranked.first().map(|candidate| candidate.label.clone());
        ranked
            .into_iter()
            .map(|candidate| {
                let is_best = best.as_deref() == Some(candidate.label.as_str());
                ResolverSnapshot {
                    label: candidate.label,
                    protocol: candidate.protocol,
                    p95_us: candidate.p95_us,
                    consistency_pct: candidate.consistency_pct,
                    best: is_best,
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub colo: String,
    pub asn: String,
    pub egress_ip: String,
}

pub fn identity_drift(previous: &Identity, current: &Identity) -> Vec<net_core::DriftReading> {
    [
        ("colo", &previous.colo, &current.colo),
        ("asn", &previous.asn, &current.asn),
        ("egress_ip", &previous.egress_ip, &current.egress_ip),
    ]
    .into_iter()
    .filter_map(|(field, from, to)| {
        if from.is_empty() || from == "?" || from == to {
            return None;
        }
        Some(net_core::DriftReading {
            field: field.to_string(),
            from: from.clone(),
            to: to.clone(),
        })
    })
    .collect()
}

struct TestRun {
    label: String,
    started: Instant,
    duration: Duration,
    baseline: Baseline,
}

#[derive(Default)]
pub struct AbRunner {
    run: Option<TestRun>,
    finished: Option<TestStatus>,
}

impl AbRunner {
    pub fn start(&mut self, label: String, duration_secs: u64, baseline: Baseline) {
        self.run = Some(TestRun {
            label,
            started: Instant::now(),
            duration: Duration::from_secs(duration_secs.max(1)),
            baseline,
        });
        self.finished = None;
    }

    pub fn tick(&mut self, current: &TargetStats) -> Option<TestStatus> {
        let run = self.run.as_ref()?;
        if run.started.elapsed() >= run.duration {
            return self.stop(current);
        }
        None
    }

    pub fn stop(&mut self, current: &TargetStats) -> Option<TestStatus> {
        let run = self.run.take()?;
        let status = run.status(current, TestState::Done);
        self.finished = Some(status.clone());
        Some(status)
    }

    pub fn status(&self, current: &TargetStats) -> Option<TestStatus> {
        match &self.run {
            Some(run) => Some(run.status(current, TestState::Running)),
            None => self.finished.clone(),
        }
    }

    pub fn is_running(&self) -> bool {
        self.run.is_some()
    }
}

impl TestRun {
    fn status(&self, current: &TargetStats, state: TestState) -> TestStatus {
        let delta: Delta = self.baseline.delta(current);
        TestStatus {
            label: self.label.clone(),
            state,
            elapsed_s: self.started.elapsed().as_secs(),
            duration_s: self.duration.as_secs(),
            baseline: Some(self.baseline),
            current: Some(*current),
            delta: Some(delta),
        }
    }
}

/// Append-only NDJSON with a hard size cap. When full, the current file is
/// rotated to `<name>.old` and a fresh one starts.
pub struct Rollup {
    path: PathBuf,
    max_bytes: u64,
}

impl Rollup {
    pub fn new(path: PathBuf, max_bytes: u64) -> Self {
        Self { path, max_bytes }
    }

    pub fn append<T: serde::Serialize>(&self, value: &T) -> io::Result<()> {
        let line = serde_json::to_vec(value).map_err(io::Error::other)?;
        let size = std::fs::metadata(&self.path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);

        if size + line.len() as u64 + 1 > self.max_bytes {
            let old = self.path.with_extension("old");
            let _ = std::fs::remove_file(&old);
            if self.path.exists() {
                std::fs::rename(&self.path, &old)?;
            }
        }

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(&line)?;
        file.write_all(b"\n")
    }
}

/// Write the advisory report. Redaction is applied to the serialized text so
/// addresses nested anywhere in the snapshot are masked.
pub fn write_report(
    path: &Path,
    snapshot: &DaemonSnapshot,
    redact: bool,
    export_dns_profile: bool,
) -> io::Result<()> {
    let profile = if export_dns_profile {
        snapshot.resolvers.first().map(|resolver| {
            serde_json::json!({
                "resolver": resolver.label,
                "protocol": resolver.protocol,
                "p95_us": resolver.p95_us,
                "consistency_pct": resolver.consistency_pct,
            })
        })
    } else {
        None
    };

    let report = serde_json::json!({
        "schema_version": snapshot.schema_version,
        "exported_at_unix_s": unix_now(),
        "snapshot": snapshot,
        "advisory_dns_profile": profile,
        "note": "advisory only; netprobe does not change system DNS or routes",
    });

    let text = serde_json::to_string_pretty(&report).map_err(io::Error::other)?;
    let text = Redaction::new(redact).apply(&text);

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, text.as_bytes())
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Keep only the newest `capacity` drift events.
pub fn push_drift(
    log: &mut VecDeque<net_core::DriftReading>,
    capacity: usize,
    events: impl IntoIterator<Item = net_core::DriftReading>,
) {
    for event in events {
        if log.len() == capacity {
            log.pop_front();
        }
        log.push_back(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(seq: u64, rtt_us: Option<u32>) -> Sample {
        Sample { seq, rtt_us }
    }

    fn stats(p95_us: u32) -> TargetStats {
        TargetStats {
            p50_us: p95_us / 2,
            p95_us,
            p99_us: p95_us,
            samples: 1,
            ..Default::default()
        }
    }

    fn dns(elapsed_us: u32, answers: &[&str]) -> DnsAnswer {
        DnsAnswer {
            answers: answers.iter().map(|ip| ip.parse().unwrap()).collect(),
            elapsed_us,
        }
    }

    #[test]
    fn registry_keys_by_target_and_windows() {
        let mut registry = TargetRegistry::default();
        let id = TargetId::primary();
        for seq in 0..70 {
            registry.record(&id, sample(seq, Some(seq as u32 + 1)));
        }
        registry.record(&id, sample(70, Some(1)));

        assert_eq!(registry.entries().len(), 1);
        let stats = registry.entries()[0].series.stats();
        assert_eq!(stats.samples, TARGET_WINDOW as u32);
        assert!(stats.p99_us >= 69);
    }

    #[test]
    fn registry_baselines_exclude_the_current_point() {
        let mut registry = TargetRegistry::default();
        let id = TargetId::primary();
        registry.record(&id, sample(0, Some(10_000)));
        registry.record(&id, sample(1, Some(10_000)));
        registry.advance_baselines();

        registry.record(&id, sample(2, Some(30_000)));
        registry.record(&id, sample(3, Some(30_000)));
        registry.record(&id, sample(4, Some(30_000)));
        let snapshots = registry.snapshots();
        let snapshot = &snapshots[0];
        assert_eq!(snapshot.baseline.unwrap().p95_us, 10_000.0);
        assert!(snapshot.delta.unwrap().regressed);
    }

    #[test]
    fn registry_ranks_by_loss_then_jitter() {
        let mut registry = TargetRegistry::default();
        registry.record(&TargetId::primary(), sample(0, None));
        registry.record(&TargetId::primary(), sample(1, Some(100_000)));
        registry.record(&TargetId::cloudflare(), sample(0, Some(1_000)));

        let snapshots = registry.snapshots();
        assert_eq!(snapshots[0].id, TargetId::cloudflare());
        assert_eq!(snapshots[0].stats.loss_pct, 0.0);
    }

    #[test]
    fn legacy_rows_cover_primary_gateway_and_dns() {
        let mut registry = TargetRegistry::default();
        registry.record(&TargetId::primary(), sample(0, Some(10_000)));
        registry.record(
            &TargetId::new(TargetKind::Gateway, "192.168.1.1:443"),
            sample(0, Some(2_000)),
        );

        let rows = legacy_probe_rows(&registry);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].kind, "primary");
        assert_eq!(rows[1].target, "192.168.1.1:443");
    }

    #[test]
    fn resolver_consistency_drops_when_answers_diverge() {
        let mut tracker = ResolverTracker::default();
        let server: SocketAddr = "1.1.1.1:53".parse().unwrap();

        tracker.record(server, &dns(5_000, &["1.2.3.4"]));
        assert_eq!(tracker.entries[0].consistency_pct, 100.0);

        tracker.record(server, &dns(6_000, &["9.9.9.9"]));
        assert!(tracker.entries[0].consistency_pct < 100.0);
        assert_eq!(tracker.snapshots()[0].label, server.to_string());
    }

    #[test]
    fn resolver_loss_penalizes_consistency() {
        let mut tracker = ResolverTracker::default();
        let server: SocketAddr = "1.1.1.1:53".parse().unwrap();
        tracker.record(server, &dns(5_000, &["1.2.3.4"]));
        let before = tracker.entries[0].consistency_pct;
        tracker.record_loss(server);
        assert!(tracker.entries[0].consistency_pct < before);
        assert_eq!(tracker.entries[0].series.stats().loss_pct, 50.0);
    }

    #[test]
    fn identity_drift_skips_unknown_and_unchanged_fields() {
        let previous = Identity {
            colo: "SJC".to_string(),
            asn: "?".to_string(),
            egress_ip: "203.0.113.7".to_string(),
        };
        let current = Identity {
            colo: "LAX".to_string(),
            asn: "13335".to_string(),
            egress_ip: "203.0.113.7".to_string(),
        };

        let drift = identity_drift(&previous, &current);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].field, "colo");
        assert_eq!(drift[0].from, "SJC");
        assert_eq!(drift[0].to, "LAX");
    }

    #[test]
    fn ab_runner_reports_running_then_done_once() {
        let mut runner = AbRunner::default();
        let baseline = Baseline {
            p95_us: 10_000.0,
            ..Default::default()
        };
        runner.start("evening".to_string(), 30, baseline);

        let current = stats(20_000);
        assert!(runner.tick(&current).is_none());
        assert_eq!(runner.status(&current).unwrap().state, TestState::Running);

        let done = runner.stop(&current).unwrap();
        assert_eq!(done.state, TestState::Done);
        assert!(done.delta.unwrap().regressed);
        assert!(runner.tick(&current).is_none(), "done run repeated");
    }

    #[test]
    fn rollup_rotates_at_the_cap() {
        let dir = std::env::temp_dir().join(format!("netprobe-rollup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.ndjson");
        let rollup = Rollup::new(path.clone(), 160);

        for index in 0..10 {
            rollup
                .append(&serde_json::json!({ "index": index, "value": "x".repeat(20) }))
                .unwrap();
        }

        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size <= 160, "rollup grew to {size}");
        assert!(path.with_extension("old").exists());
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_redacts_addresses_by_default() {
        let dir = std::env::temp_dir().join(format!("netprobe-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("report.json");

        let snapshot = DaemonSnapshot {
            colo: "SJC".to_string(),
            targets: vec![TargetSnapshot {
                id: TargetId::game("203.0.113.7"),
                stats: TargetStats::default(),
                baseline: None,
                delta: None,
            }],
            resolvers: vec![ResolverSnapshot {
                label: "1.1.1.1:53".to_string(),
                protocol: "udp".to_string(),
                p95_us: 5_000,
                consistency_pct: 100.0,
                best: true,
            }],
            ..Default::default()
        };

        write_report(&path, &snapshot, true, true).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("113.7"), "public octet leaked: {text}");
        assert!(text.contains("203.0.x.x"));
        assert!(text.contains("advisory_dns_profile"));
        assert!(text.contains("1.1.x.x:53"));

        write_report(&path, &snapshot, false, false).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("203.0.113.7"));
        assert!(text.contains("\"advisory_dns_profile\": null"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drift_log_is_bounded() {
        let mut log = VecDeque::new();
        for index in 0..5 {
            push_drift(
                &mut log,
                2,
                [net_core::DriftReading {
                    field: format!("f{index}"),
                    from: "a".to_string(),
                    to: "b".to_string(),
                }],
            );
        }
        assert_eq!(log.len(), 2);
        assert_eq!(log.back().unwrap().field, "f4");
    }
}
