//! Pure root-cause rules over one measurement window.

use crate::target::{Baseline, TargetId, TargetKind, TargetStats};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FindingCode {
    GatewaySpike,
    WifiContention,
    DnsSlowOrUnstable,
    MtuBlackhole,
    IspPeeringDegradation,
    RouteOrNatDrift,
    BufferbloatSuspect,
}

impl FindingCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GatewaySpike => "gateway_spike",
            Self::WifiContention => "wifi_contention",
            Self::DnsSlowOrUnstable => "dns_slow_or_unstable",
            Self::MtuBlackhole => "mtu_blackhole",
            Self::IspPeeringDegradation => "isp_peering_degradation",
            Self::RouteOrNatDrift => "route_or_nat_drift",
            Self::BufferbloatSuspect => "bufferbloat_suspect",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Finding {
    pub code: FindingCode,
    pub severity: Severity,
    /// 0 to 100. Higher means the evidence fits the rule more closely.
    pub confidence: u8,
    pub evidence: Vec<String>,
    pub remediation: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Medium {
    #[default]
    Unknown,
    Wifi,
    Ethernet,
}

impl Medium {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Wifi => "wifi",
            Self::Ethernet => "ethernet",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct InterfaceReading {
    pub medium: Medium,
    pub rssi_dbm: Option<i16>,
    pub channel: Option<u16>,
    pub ecn: Option<bool>,
    pub qdisc: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MtuReading {
    pub largest_ok_mtu: Option<u16>,
    pub df_failed_at: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DriftReading {
    pub field: String,
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ResolverReading {
    pub label: String,
    pub protocol: String,
    pub p95_us: u32,
    pub consistency_pct: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BufferbloatReading {
    pub tx_bytes_per_s: u64,
    pub rtt_delta_us: i64,
    pub ecn: Option<bool>,
    pub qdisc: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiagnosisInput {
    pub targets: Vec<(TargetId, TargetStats)>,
    pub baselines: Vec<(TargetId, Baseline)>,
    pub resolvers: Vec<ResolverReading>,
    pub mtu: Option<MtuReading>,
    pub drift: Vec<DriftReading>,
    pub interface: Option<InterfaceReading>,
    pub bufferbloat: Option<BufferbloatReading>,
}

/// Run every rule and return findings with the most severe first.
pub fn diagnose(input: &DiagnosisInput) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(finding) = gateway_spike(input) {
        findings.push(finding);
    }
    if let Some(finding) = wifi_contention(input) {
        findings.push(finding);
    }
    if let Some(finding) = dns_slow_or_unstable(input) {
        findings.push(finding);
    }
    if let Some(finding) = mtu_blackhole(input) {
        findings.push(finding);
    }
    if let Some(finding) = isp_peering_degradation(input) {
        findings.push(finding);
    }
    if let Some(finding) = route_or_nat_drift(input) {
        findings.push(finding);
    }
    if let Some(finding) = bufferbloat_suspect(input) {
        findings.push(finding);
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.code.as_str().cmp(b.code.as_str()))
    });
    findings
}

fn finding(
    code: FindingCode,
    severity: Severity,
    confidence: u8,
    evidence: Vec<String>,
    remediation: &str,
) -> Finding {
    Finding {
        code,
        severity,
        confidence: confidence.min(100),
        evidence,
        remediation: remediation.to_string(),
    }
}

fn target(input: &DiagnosisInput, kind: TargetKind) -> Option<&TargetStats> {
    input
        .targets
        .iter()
        .find(|(id, _)| id.kind == kind)
        .map(|(_, stats)| stats)
}

fn baseline(input: &DiagnosisInput, kind: TargetKind) -> Option<&Baseline> {
    input
        .baselines
        .iter()
        .find(|(id, _)| id.kind == kind)
        .map(|(_, baseline)| baseline)
}

fn is_external(kind: TargetKind) -> bool {
    matches!(
        kind,
        TargetKind::Primary | TargetKind::Cloudflare | TargetKind::Game | TargetKind::Canary
    )
}

fn external_regressed(input: &DiagnosisInput) -> Option<(TargetId, TargetStats, f32)> {
    for (id, stats) in &input.targets {
        if !is_external(id.kind) || stats.samples == 0 {
            continue;
        }
        let p95_delta = baseline(input, id.kind)
            .map(|baseline| baseline.delta(stats).p95_us)
            .unwrap_or(0.0);
        if stats.loss_pct >= 1.0 || p95_delta >= 5_000.0 || stats.p99_us >= 150_000 {
            return Some((id.clone(), *stats, p95_delta));
        }
    }
    None
}

fn gateway_spike(input: &DiagnosisInput) -> Option<Finding> {
    let gateway = target(input, TargetKind::Gateway)?;
    if gateway.samples == 0 {
        return None;
    }
    let gateway_baseline = baseline(input, TargetKind::Gateway)?;
    let delta = gateway_baseline.delta(gateway);
    let bad = gateway.loss_pct > 0.0 || delta.p95_us >= 5_000.0 || gateway.p95_us >= 50_000;
    if !bad {
        return None;
    }

    let external = external_regressed(input);
    let external_ok = external.is_none();
    let severity = if gateway.loss_pct >= 5.0 || delta.p95_us >= 50_000.0 {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let mut evidence = vec![
        format!(
            "gateway p95 {:.1}ms, loss {:.1}%",
            gateway.p95_us as f32 / 1000.0,
            gateway.loss_pct
        ),
        format!(
            "gateway baseline p95 {:.1}ms",
            gateway_baseline.p95_us / 1000.0
        ),
    ];
    match external {
        Some((id, stats, p95_delta)) => evidence.push(format!(
            "{id} p95 {:.1}ms, loss {:.1}%, delta {:+.1}ms",
            stats.p95_us as f32 / 1000.0,
            stats.loss_pct,
            p95_delta / 1000.0
        )),
        None => evidence.push("external targets are near their baseline".to_string()),
    }

    Some(finding(
        FindingCode::GatewaySpike,
        severity,
        if external_ok { 80 } else { 60 },
        evidence,
        "Check the gateway link, the Wi-Fi signal, and local upload congestion.",
    ))
}

fn wifi_contention(input: &DiagnosisInput) -> Option<Finding> {
    let interface = input.interface.as_ref()?;
    if interface.medium != Medium::Wifi {
        return None;
    }

    let weak_signal = interface.rssi_dbm.is_some_and(|rssi| rssi < -70);
    let gateway_bad = target(input, TargetKind::Gateway).is_some_and(|gateway| {
        gateway.loss_pct > 0.0
            || baseline(input, TargetKind::Gateway)
                .is_some_and(|baseline| baseline.delta(gateway).p95_us >= 5_000.0)
    });
    if !weak_signal && !(gateway_bad && interface.channel.is_some()) {
        return None;
    }

    let mut evidence = vec![match interface.rssi_dbm {
        Some(rssi) => format!("Wi-Fi RSSI {rssi} dBm"),
        None => "Wi-Fi medium, RSSI unavailable".to_string(),
    }];
    if let Some(channel) = interface.channel {
        evidence.push(format!("channel {channel}"));
    }
    if let Some(gateway) = target(input, TargetKind::Gateway) {
        evidence.push(format!(
            "gateway p95 {:.1}ms, loss {:.1}%",
            gateway.p95_us as f32 / 1000.0,
            gateway.loss_pct
        ));
    }

    Some(finding(
        FindingCode::WifiContention,
        Severity::Warning,
        if weak_signal { 75 } else { 50 },
        evidence,
        "Move closer to the access point, prefer 5 GHz, or change channel.",
    ))
}

fn dns_slow_or_unstable(input: &DiagnosisInput) -> Option<Finding> {
    let primary_p95 = target(input, TargetKind::Primary)
        .map(|stats| stats.p95_us)
        .unwrap_or(0);
    let worst = input.resolvers.iter().min_by(|a, b| {
        a.consistency_pct
            .partial_cmp(&b.consistency_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.p95_us.cmp(&a.p95_us))
    })?;

    let slow = primary_p95 > 0 && worst.p95_us > primary_p95.saturating_add(20_000);
    let unstable = worst.consistency_pct < 90.0;
    if !slow && !unstable {
        return None;
    }

    let severity = if worst.consistency_pct < 50.0 {
        Severity::Critical
    } else {
        Severity::Warning
    };
    Some(finding(
        FindingCode::DnsSlowOrUnstable,
        severity,
        if unstable { 85 } else { 65 },
        vec![
            format!(
                "{} {} p95 {:.1}ms, consistency {:.1}%",
                worst.label,
                worst.protocol,
                worst.p95_us as f32 / 1000.0,
                worst.consistency_pct
            ),
            format!("primary RTT p95 {:.1}ms", primary_p95 as f32 / 1000.0),
        ],
        "Compare resolvers and pin the most consistent one, or switch away from the ISP resolver.",
    ))
}

fn mtu_blackhole(input: &DiagnosisInput) -> Option<Finding> {
    let mtu = input.mtu?;
    let failed_below_ethernet = mtu.df_failed_at.is_some_and(|size| size < 1500);
    let small_ok = mtu.largest_ok_mtu.is_some_and(|size| size < 1400);
    if !failed_below_ethernet && !small_ok {
        return None;
    }

    let severity = if mtu.largest_ok_mtu.is_some_and(|size| size < 1280) {
        Severity::Critical
    } else {
        Severity::Warning
    };
    Some(finding(
        FindingCode::MtuBlackhole,
        severity,
        80,
        vec![
            format!(
                "largest working MTU {}",
                mtu.largest_ok_mtu
                    .map(|size| size.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            ),
            format!(
                "DF probe failed at {}",
                mtu.df_failed_at
                    .map(|size| size.to_string())
                    .unwrap_or_else(|| "never".to_string())
            ),
        ],
        "Lower the interface MTU to the largest working value, or fix the tunnel or PPPoE MTU.",
    ))
}

fn isp_peering_degradation(input: &DiagnosisInput) -> Option<Finding> {
    let gateway_ok = target(input, TargetKind::Gateway)
        .is_none_or(|gateway| gateway.loss_pct < 1.0 && gateway.p95_us < 50_000);
    if !gateway_ok {
        return None;
    }

    let (id, stats, p95_delta) = external_regressed(input)?;
    let severity = if stats.loss_pct >= 5.0 || stats.p99_us >= 300_000 {
        Severity::Critical
    } else {
        Severity::Warning
    };

    Some(finding(
        FindingCode::IspPeeringDegradation,
        severity,
        70,
        vec![
            "gateway is healthy".to_string(),
            format!(
                "{id} p95 {:.1}ms, p99 {:.1}ms, loss {:.1}%, delta {:+.1}ms",
                stats.p95_us as f32 / 1000.0,
                stats.p99_us as f32 / 1000.0,
                stats.loss_pct,
                p95_delta / 1000.0
            ),
        ],
        "Compare other destinations, then report the route to the ISP or try another path.",
    ))
}

fn route_or_nat_drift(input: &DiagnosisInput) -> Option<Finding> {
    if input.drift.is_empty() {
        return None;
    }

    let evidence: Vec<String> = input
        .drift
        .iter()
        .map(|event| format!("{}: {} -> {}", event.field, event.from, event.to))
        .collect();
    Some(finding(
        FindingCode::RouteOrNatDrift,
        Severity::Warning,
        90,
        evidence,
        "Reconnect the tunnel or VPN, or wait for the ISP route to settle.",
    ))
}

fn bufferbloat_suspect(input: &DiagnosisInput) -> Option<Finding> {
    let load = input.bufferbloat.as_ref()?;
    if load.tx_bytes_per_s < 100_000 || load.rtt_delta_us < 20_000 {
        return None;
    }

    let mut evidence = vec![
        format!("uplink {} KiB/s", load.tx_bytes_per_s / 1024),
        format!("RTT delta {:+.1}ms", load.rtt_delta_us as f32 / 1000.0),
    ];
    if let Some(ecn) = load.ecn {
        evidence.push(format!("ECN {}", if ecn { "on" } else { "off" }));
    }
    if let Some(qdisc) = &load.qdisc {
        evidence.push(format!("qdisc {qdisc}"));
    }

    Some(finding(
        FindingCode::BufferbloatSuspect,
        Severity::Warning,
        65,
        evidence,
        "Try CAKE or FQ-CoDel on the uplink, or cap upload while playing.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(p95_us: u32, p99_us: u32, loss_pct: f32) -> TargetStats {
        TargetStats {
            p50_us: p95_us / 2,
            p95_us,
            p99_us,
            loss_pct,
            samples: 10,
            ..Default::default()
        }
    }

    fn baseline(p95_us: f32) -> Baseline {
        Baseline {
            p50_us: p95_us / 2.0,
            p95_us,
            jitter_us: 1_000.0,
            loss_pct: 0.0,
            samples: 10,
        }
    }

    fn input() -> DiagnosisInput {
        DiagnosisInput::default()
    }

    #[test]
    fn healthy_input_has_no_findings() {
        let mut input = input();
        input.targets = vec![
            (TargetId::gateway(), stats(2_000, 3_000, 0.0)),
            (TargetId::primary(), stats(10_000, 15_000, 0.0)),
        ];
        input.baselines = vec![
            (TargetId::gateway(), baseline(2_000.0)),
            (TargetId::primary(), baseline(10_000.0)),
        ];
        input.resolvers = vec![ResolverReading {
            label: "1.1.1.1".to_string(),
            protocol: "udp".to_string(),
            p95_us: 8_000,
            consistency_pct: 100.0,
        }];
        input.interface = Some(InterfaceReading {
            medium: Medium::Ethernet,
            ..Default::default()
        });

        assert!(diagnose(&input).is_empty());
    }

    #[test]
    fn gateway_spike_when_external_targets_are_flat() {
        let mut input = input();
        input.targets = vec![
            (TargetId::gateway(), stats(40_000, 60_000, 0.0)),
            (TargetId::primary(), stats(10_000, 15_000, 0.0)),
        ];
        input.baselines = vec![
            (TargetId::gateway(), baseline(5_000.0)),
            (TargetId::primary(), baseline(10_000.0)),
        ];

        let findings = diagnose(&input);
        assert_eq!(findings[0].code, FindingCode::GatewaySpike);
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn wifi_contention_needs_wifi_and_a_weak_signal_or_gateway_spike() {
        let mut input = input();
        input.interface = Some(InterfaceReading {
            medium: Medium::Wifi,
            rssi_dbm: Some(-80),
            channel: Some(6),
            ..Default::default()
        });
        assert_eq!(diagnose(&input)[0].code, FindingCode::WifiContention);

        input.interface = Some(InterfaceReading {
            medium: Medium::Ethernet,
            rssi_dbm: Some(-80),
            ..Default::default()
        });
        assert!(diagnose(&input).is_empty());
    }

    #[test]
    fn dns_slow_when_resolver_lags_primary() {
        let mut input = input();
        input.targets = vec![(TargetId::primary(), stats(10_000, 15_000, 0.0))];
        input.resolvers = vec![ResolverReading {
            label: "192.168.1.1".to_string(),
            protocol: "udp".to_string(),
            p95_us: 60_000,
            consistency_pct: 100.0,
        }];
        assert_eq!(diagnose(&input)[0].code, FindingCode::DnsSlowOrUnstable);
    }

    #[test]
    fn dns_unstable_when_answers_disagree() {
        let mut input = input();
        input.resolvers = vec![ResolverReading {
            label: "8.8.8.8".to_string(),
            protocol: "doh".to_string(),
            p95_us: 10_000,
            consistency_pct: 40.0,
        }];
        let findings = diagnose(&input);
        assert_eq!(findings[0].code, FindingCode::DnsSlowOrUnstable);
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn mtu_blackhole_below_ethernet() {
        let mut input = input();
        input.mtu = Some(MtuReading {
            largest_ok_mtu: Some(1_460),
            df_failed_at: Some(1_472),
        });
        assert_eq!(diagnose(&input)[0].code, FindingCode::MtuBlackhole);
    }

    #[test]
    fn isp_peering_needs_a_healthy_gateway() {
        let mut input = input();
        input.targets = vec![
            (TargetId::gateway(), stats(2_000, 3_000, 0.0)),
            (TargetId::cloudflare(), stats(120_000, 400_000, 6.0)),
        ];
        assert_eq!(diagnose(&input)[0].code, FindingCode::IspPeeringDegradation);

        input.targets[0].1 = stats(80_000, 120_000, 8.0);
        assert!(diagnose(&input)
            .iter()
            .all(|finding| finding.code != FindingCode::IspPeeringDegradation));
    }

    #[test]
    fn route_drift_reports_each_field() {
        let mut input = input();
        input.drift = vec![
            DriftReading {
                field: "egress_ip".to_string(),
                from: "203.0.113.7".to_string(),
                to: "203.0.113.8".to_string(),
            },
            DriftReading {
                field: "colo".to_string(),
                from: "SJC".to_string(),
                to: "LAX".to_string(),
            },
        ];
        let findings = diagnose(&input);
        assert_eq!(findings[0].code, FindingCode::RouteOrNatDrift);
        assert_eq!(findings[0].evidence.len(), 2);
    }

    #[test]
    fn bufferbloat_needs_load_and_an_rtt_climb() {
        let mut input = input();
        input.bufferbloat = Some(BufferbloatReading {
            tx_bytes_per_s: 500_000,
            rtt_delta_us: 25_000,
            ecn: Some(false),
            qdisc: Some("pfifo_fast".to_string()),
        });
        assert_eq!(diagnose(&input)[0].code, FindingCode::BufferbloatSuspect);

        input.bufferbloat = Some(BufferbloatReading {
            tx_bytes_per_s: 500_000,
            rtt_delta_us: 5_000,
            ..Default::default()
        });
        assert!(diagnose(&input).is_empty());
    }
}
