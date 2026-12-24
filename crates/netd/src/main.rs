mod config;
mod state;

use net_core::{
    diagnose, BaselineWindow, BufferbloatReading, DiagnosisInput, DriftReading, InterfaceReading,
    MtuReading, ResolverReading, Sample, TargetId, TargetKind, TargetStats,
};
use netd::ipc::{DaemonCommand, DaemonSnapshot, ExportState, ExportStatus, SCHEMA_VERSION};
use state::{
    identity_drift, legacy_probe_rows, push_drift, write_report, AbRunner, Identity,
    ResolverTracker, Rollup, TargetRegistry, BASELINE_POINTS,
};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, Instant};
use worker::sockets::Flow;

#[cfg(windows)]
use netd::ipc::serve_named_pipe as serve;
#[cfg(unix)]
use netd::ipc::serve_unix as serve;

const WINDOW: usize = 64;
const MAX_BACKOFF: Duration = Duration::from_secs(8);
const INTERFACE_REFRESH_TICKS: u64 = 10;
const SOCKET_REFRESH_TICKS: u64 = 10;
const COUNTER_SAMPLE_TICKS: u64 = 5;
const MTU_INTERVAL: Duration = Duration::from_secs(300);
const ROLLUP_MAX_BYTES: u64 = 2 * 1024 * 1024;
const DRIFT_CAPACITY: usize = 16;
const MAX_GAME_TARGETS: usize = 3;
const MAX_CUSTOM_TARGETS: usize = 4;

const USAGE: &str = "\
Usage: netd [OPTIONS]

  -d, --daemon         run in the background and exit
      --stop           stop the daemon listening on the endpoint
      --socket PATH    IPC endpoint (default: $NETD_SOCKET or $XDG_RUNTIME_DIR/netd.sock)
      --config PATH    config file (default: $NETPROBE_CONFIG or $XDG_CONFIG_HOME/netprobe/config.toml, else ~/.config/netprobe/config.toml)
      --log-file PATH  background stderr log (default: <socket>.log)
  -h, --help           show this help";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    socket: PathBuf,
    daemon: bool,
    stop: bool,
    config: Option<PathBuf>,
    log_file: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Run(Options),
    Help,
}

fn parse_args(
    args: impl IntoIterator<Item = OsString>,
    default_socket: PathBuf,
) -> Result<Mode, String> {
    let mut options = Options {
        socket: default_socket,
        daemon: false,
        stop: false,
        config: None,
        log_file: None,
    };
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-d" | "--daemon") => options.daemon = true,
            Some("--stop") => options.stop = true,
            Some("--socket") => {
                options.socket = PathBuf::from(args.next().ok_or("--socket needs a path")?)
            }
            Some("--config") => {
                options.config = Some(PathBuf::from(args.next().ok_or("--config needs a path")?))
            }
            Some("--log-file") => {
                options.log_file =
                    Some(PathBuf::from(args.next().ok_or("--log-file needs a path")?))
            }
            Some("-h" | "--help") => return Ok(Mode::Help),
            Some(other) => return Err(format!("unknown argument: {other}")),
            None => return Err(format!("invalid argument: {}", arg.to_string_lossy())),
        }
    }

    if options.daemon && options.stop {
        return Err("--daemon and --stop cannot be combined".to_string());
    }

    Ok(Mode::Run(options))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanaryState {
    colo: String,
    asn: String,
    egress_ip: String,
    h3_rtt_ms: Option<u32>,
    enabled: bool,
    generation: u64,
}

impl Default for CanaryState {
    fn default() -> Self {
        Self {
            colo: "?".to_string(),
            asn: "?".to_string(),
            egress_ip: "?".to_string(),
            h3_rtt_ms: None,
            enabled: true,
            generation: 0,
        }
    }
}

struct ProbeOutcome {
    id: TargetId,
    rtt_us: Option<u32>,
    dns: Option<(SocketAddr, Option<worker::DnsAnswer>)>,
}

struct ExportRequest {
    path: String,
    redact: bool,
    dns_profile: bool,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run_main().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("netd: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run_main() -> io::Result<()> {
    let default_socket = std::env::var_os("NETD_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(netd::default_socket_path);

    let mode = match parse_args(std::env::args_os().skip(1), default_socket) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("netd: {err}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    let Mode::Run(options) = mode else {
        println!("{USAGE}");
        return Ok(());
    };

    if options.stop {
        return stop(&options.socket).await;
    }

    let env_config = std::env::var_os("NETPROBE_CONFIG").map(PathBuf::from);
    let (config_path, config_required) = config::resolve_config_path(
        options.config.as_deref(),
        env_config.as_deref(),
        std::env::var_os("XDG_CONFIG_HOME").as_ref(),
        std::env::var_os("HOME").as_ref(),
    );
    let (loaded_config, daemon_config) = config::load(
        config_path.as_deref(),
        config_required,
        &config::EnvOverrides::from_env(),
    )
    .map_err(io::Error::other)?;

    if options.daemon {
        return spawn_background(&options, loaded_config.as_deref());
    }

    run(options.socket, daemon_config).await
}

async fn stop(socket: &std::path::Path) -> io::Result<()> {
    let mut stream = match netd::ipc::connect(socket).await {
        Ok(stream) => stream,
        Err(err) if no_daemon(&err) => {
            println!("no netd listening on {}", socket.display());
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    if let Err(err) = netd::ipc::write_command(&mut stream, &DaemonCommand::Shutdown).await {
        if no_daemon(&err) {
            println!("no netd listening on {}", socket.display());
            return Ok(());
        }
        return Err(err);
    }
    drop(stream);

    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if netd::ipc::connect(socket).await.is_err() {
            println!("netd stopped on {}", socket.display());
            return Ok(());
        }
    }

    Err(io::Error::other(format!(
        "netd on {} did not stop within 2s",
        socket.display()
    )))
}

fn no_daemon(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::BrokenPipe
    )
}

fn spawn_background(options: &Options, config_path: Option<&std::path::Path>) -> io::Result<()> {
    let log_path = options
        .log_file
        .clone()
        .unwrap_or_else(|| options.socket.with_extension("log"));

    if let Some(parent) = log_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;

    let mut command = Command::new(std::env::current_exe()?);
    command.arg("--socket").arg(&options.socket);
    if let Some(path) = config_path {
        command.arg("--config").arg(path);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0000_0008);
    }

    let mut child = command.spawn()?;
    std::thread::sleep(Duration::from_millis(250));
    if let Some(status) = child.try_wait()? {
        return Err(io::Error::other(format!(
            "background process exited with {status}; see {}",
            log_path.display()
        )));
    }

    println!("netd running in background");
    println!("  pid       {}", child.id());
    println!("  endpoint  {}", options.socket.display());
    if let Some(path) = config_path {
        println!("  config    {}", path.display());
    }
    println!("  log       {}", log_path.display());
    Ok(())
}

async fn run(socket: PathBuf, daemon_config: config::DaemonConfig) -> io::Result<()> {
    let (snapshot_tx, snapshot_rx) = watch::channel(DaemonSnapshot::default());
    let (command_tx, command_rx) = mpsc::channel(8);
    let (canary_tx, canary_rx) = watch::channel(CanaryState::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (mtu_tx, mtu_rx) = watch::channel(None);

    #[cfg(feature = "h3-canary")]
    tokio::spawn(trace_loop(canary_tx.clone()));
    tokio::spawn(mtu_loop(mtu_tx));

    let probe_task = tokio::spawn(probe_loop(
        snapshot_tx,
        canary_rx,
        canary_tx,
        command_rx,
        shutdown_tx,
        mtu_rx,
        Rollup::new(socket.with_extension("ndjson"), ROLLUP_MAX_BYTES),
        daemon_config,
    ));

    let result = tokio::select! {
        result = serve(&socket, snapshot_rx, command_tx) => result,
        _ = shutdown_signal() => Ok(()),
        _ = wait_for_shutdown(shutdown_rx) => Ok(()),
    };

    probe_task.abort();
    result
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    loop {
        let stopped = *rx.borrow_and_update();
        if stopped {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn mtu_loop(tx: watch::Sender<Option<MtuReading>>) {
    let host: IpAddr = "1.1.1.1".parse().expect("static address");
    loop {
        // A plain ICMP reply proves the path answers at all. Without it, a DF
        // failure says nothing about MTU.
        if worker::ping_rtt_us(host, Duration::from_millis(500))
            .await
            .is_some()
        {
            let probe = worker::pmtu_probe(host, Duration::from_millis(500)).await;
            let _ = tx.send(Some(MtuReading {
                largest_ok_mtu: probe.largest_ok_mtu,
                df_failed_at: probe.df_failed_at,
            }));
        } else {
            let _ = tx.send(None);
        }
        sleep(MTU_INTERVAL).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_loop(
    tx: watch::Sender<DaemonSnapshot>,
    canary_rx: watch::Receiver<CanaryState>,
    canary_tx: watch::Sender<CanaryState>,
    mut commands: mpsc::Receiver<DaemonCommand>,
    shutdown: watch::Sender<bool>,
    mtu_rx: watch::Receiver<Option<MtuReading>>,
    rollup: Rollup,
    daemon_config: config::DaemonConfig,
) {
    let started = Instant::now();
    let gateway = worker::default_gateway();
    let mut registry = TargetRegistry::default();
    let mut resolvers = ResolverTracker::default();
    let mut aggregate_baseline: BaselineWindow<BASELINE_POINTS> = BaselineWindow::new();
    let mut ab = AbRunner::default();
    let mut drift: VecDeque<DriftReading> = VecDeque::new();
    let mut last_identity = Identity::default();
    let mut seen_generation = 0u64;
    let mut interface = InterfaceReading::default();
    let mut bufferbloat: Option<BufferbloatReading> = None;
    let mut counters: Option<(u64, u64, Instant)> = None;
    let config::DaemonConfig {
        probe_interval,
        probe_timeout,
        max_resolvers,
        extra_resolvers,
        targets: custom_targets,
        socket_filter,
    } = daemon_config;
    let mut game_flows: Vec<Flow> = Vec::new();
    let mut resolver_servers: Vec<SocketAddr> = worker::resolver_candidates_with(&extra_resolvers)
        .into_iter()
        .take(max_resolvers)
        .collect();
    let mut export = ExportStatus::default();
    let mut pending_export: Option<ExportRequest> = None;
    let mut ring = net_core::RingBuffer::<WINDOW>::new();
    let mut seq = 0u64;
    let mut tick = 0u64;
    let mut failures = 0u32;
    let mut delay = Duration::ZERO;
    let mut commands_open = true;
    let mut last_aggregate = TargetStats::default();
    let mut last_aggregate_rtt: Option<u32> = None;

    loop {
        loop {
            if !commands_open {
                sleep(delay).await;
                break;
            }

            let command = tokio::time::timeout(delay, commands.recv()).await;
            match command {
                Err(_) => break,
                Ok(None) => {
                    commands_open = false;
                    break;
                }
                Ok(Some(DaemonCommand::Probe)) => break,
                Ok(Some(DaemonCommand::Canary { enabled })) => {
                    canary_tx.send_modify(|state| state.enabled = enabled);
                }
                Ok(Some(DaemonCommand::StartTest {
                    label,
                    duration_secs,
                })) => {
                    if ab.is_running() {
                        if let Some(status) = ab.stop(&last_aggregate) {
                            let _ = rollup.append(&status);
                        }
                    }
                    ab.start(label, duration_secs, aggregate_baseline.baseline());
                }
                Ok(Some(DaemonCommand::StopTest)) => {
                    if let Some(status) = ab.stop(&last_aggregate) {
                        let _ = rollup.append(&status);
                    }
                }
                Ok(Some(DaemonCommand::ExportReport {
                    path,
                    redact,
                    export_dns_profile,
                })) => {
                    pending_export = Some(ExportRequest {
                        path,
                        redact,
                        dns_profile: export_dns_profile,
                    });
                }
                Ok(Some(DaemonCommand::Shutdown)) => {
                    shutdown.send_replace(true);
                    break;
                }
            }
        }

        if tick % INTERFACE_REFRESH_TICKS == 0 {
            let info = worker::interface_info();
            interface = InterfaceReading {
                medium: info.medium,
                rssi_dbm: info.rssi_dbm,
                channel: info.channel,
                ecn: info.ecn,
                qdisc: info.qdisc,
            };
        }
        if tick % SOCKET_REFRESH_TICKS == 0 {
            let table = worker::socket_table(&socket_filter);
            game_flows = table.flows;
            resolver_servers = worker::resolver_candidates_with(&extra_resolvers)
                .into_iter()
                .take(max_resolvers)
                .collect();
        }

        let outcomes = probe_round(
            gateway,
            &resolver_servers,
            &game_flows,
            &custom_targets,
            probe_timeout,
        )
        .await;

        let mut primary_rtt = None;
        for outcome in &outcomes {
            registry.record(
                &outcome.id,
                Sample {
                    seq,
                    rtt_us: outcome.rtt_us,
                },
            );
            if outcome.id.kind == TargetKind::Primary && primary_rtt.is_none() {
                primary_rtt = outcome.rtt_us;
            }
            if let Some((server, answer)) = &outcome.dns {
                match answer {
                    Some(answer) => resolvers.record(*server, answer),
                    None => resolvers.record_loss(*server),
                }
            }
        }
        let aggregate_rtt =
            primary_rtt.or_else(|| outcomes.iter().find_map(|outcome| outcome.rtt_us));
        if aggregate_rtt.is_some() {
            last_aggregate_rtt = aggregate_rtt;
        }

        let canary = canary_rx.borrow().clone();
        if canary.generation != seen_generation {
            let identity = Identity {
                colo: canary.colo.clone(),
                asn: canary.asn.clone(),
                egress_ip: canary.egress_ip.clone(),
            };
            push_drift(
                &mut drift,
                DRIFT_CAPACITY,
                identity_drift(&last_identity, &identity),
            );
            last_identity = identity;
            if let Some(h3_ms) = canary.h3_rtt_ms {
                registry.record(
                    &TargetId::canary(),
                    Sample {
                        seq,
                        rtt_us: Some(h3_ms.saturating_mul(1000)),
                    },
                );
            }
            seen_generation = canary.generation;
        }

        ring.push(Sample {
            seq,
            rtt_us: aggregate_rtt,
        });
        let stats = ring.snapshot();
        let aggregate = TargetStats {
            p50_us: stats.p50_us,
            p95_us: stats.p95_us,
            p99_us: stats.p95_us,
            jitter_us: stats.jitter_us,
            jitter_mad_us: 0,
            loss_pct: stats.loss_pct,
            samples: ring.len() as u32,
            last_seen_us: last_aggregate_rtt,
        };

        if tick % COUNTER_SAMPLE_TICKS == 0 {
            if let Some((tx_bytes, rx_bytes)) = worker::interface_counters() {
                let now = Instant::now();
                if let Some((previous_tx, _, previous_at)) = counters {
                    let elapsed = now.duration_since(previous_at).as_secs_f64().max(0.001);
                    let rate = (tx_bytes.saturating_sub(previous_tx) as f64 / elapsed) as u64;
                    let baseline = aggregate_baseline.baseline();
                    bufferbloat = Some(BufferbloatReading {
                        tx_bytes_per_s: rate,
                        rtt_delta_us: aggregate.p50_us as i64 - baseline.p50_us as i64,
                        ecn: interface.ecn,
                        qdisc: interface.qdisc.clone(),
                    });
                }
                counters = Some((tx_bytes, rx_bytes, now));
            }
        }

        let targets = registry.snapshots();
        let resolver_snapshots = resolvers.snapshots();
        let resolver_readings: Vec<ResolverReading> = resolver_snapshots
            .iter()
            .map(|resolver| ResolverReading {
                label: resolver.label.clone(),
                protocol: resolver.protocol.clone(),
                p95_us: resolver.p95_us,
                consistency_pct: resolver.consistency_pct,
            })
            .collect();
        let diagnosis = DiagnosisInput {
            targets: registry.stats_pairs(),
            baselines: targets
                .iter()
                .filter_map(|target| {
                    target
                        .baseline
                        .map(|baseline| (target.id.clone(), baseline))
                })
                .collect(),
            resolvers: resolver_readings,
            mtu: *mtu_rx.borrow(),
            drift: drift.iter().cloned().collect(),
            interface: Some(interface.clone()),
            bufferbloat: bufferbloat.clone(),
        };
        let findings = diagnose(&diagnosis);

        if let Some(status) = ab.tick(&aggregate) {
            let _ = rollup.append(&status);
        }

        let mut snapshot = DaemonSnapshot {
            schema_version: SCHEMA_VERSION,
            p50_us: stats.p50_us,
            p95_us: stats.p95_us,
            jitter_us: stats.jitter_us,
            loss_pct: stats.loss_pct,
            colo: canary.colo,
            asn: canary.asn,
            uptime_s: started.elapsed().as_secs(),
            seq,
            canary_enabled: canary.enabled,
            h3_rtt_ms: canary.h3_rtt_ms,
            probes: legacy_probe_rows(&registry),
            targets,
            resolvers: resolver_snapshots,
            findings,
            interface: interface.clone(),
            mtu: *mtu_rx.borrow(),
            drift: drift.iter().cloned().collect(),
            bufferbloat: bufferbloat.clone(),
            ab: ab.status(&aggregate),
            export: export.clone(),
        };

        if let Some(request) = pending_export.take() {
            let result = write_report(
                std::path::Path::new(&request.path),
                &snapshot,
                request.redact,
                request.dns_profile,
            );
            snapshot.export = match result {
                Ok(()) => ExportStatus {
                    path: request.path,
                    state: ExportState::Done,
                    message: "written".to_string(),
                },
                Err(err) => ExportStatus {
                    path: request.path,
                    state: ExportState::Failed,
                    message: err.to_string(),
                },
            };
            export = snapshot.export.clone();
        }

        let _ = tx.send(snapshot);
        aggregate_baseline.push(aggregate);
        registry.advance_baselines();
        last_aggregate = aggregate;
        seq = seq.wrapping_add(1);
        tick = tick.wrapping_add(1);

        delay = if aggregate_rtt.is_some() {
            failures = 0;
            probe_interval
        } else {
            failures = failures.saturating_add(1);
            net_core::backoff_jitter(failures, Duration::from_millis(500)).min(MAX_BACKOFF)
        };
    }
}

/// Comma-separated `label=host:port` entries. A bare `host:port` uses the
/// address as its label. Entries without a port are ignored.
fn parse_custom_targets(value: &str) -> Vec<(TargetId, String)> {
    value
        .split(',')
        .filter_map(|item| {
            let item = item.trim();
            if item.is_empty() {
                return None;
            }
            let (label, target) = item.split_once('=').unwrap_or((item, item));
            let target = target.trim();
            if !target.contains(':') {
                return None;
            }
            Some((TargetId::game(label.trim()), target.to_string()))
        })
        .collect()
}

async fn probe_round(
    gateway: Option<IpAddr>,
    resolvers: &[SocketAddr],
    games: &[Flow],
    custom: &[(TargetId, String)],
    timeout: Duration,
) -> Vec<ProbeOutcome> {
    let mut set = JoinSet::new();

    if let Some(gateway) = gateway {
        let id = TargetId::new(TargetKind::Gateway, gateway.to_string());
        set.spawn(async move {
            // ICMP is the cheapest liveness check. Many gateways drop TCP:443,
            // so race the common ports instead of trusting a single one.
            let mut rtt = worker::ping_rtt_us(gateway, timeout).await;
            if rtt.is_none() {
                let https = format!("{gateway}:443");
                let http = format!("{gateway}:80");
                let dns = format!("{gateway}:53");
                let (https, http, dns) = tokio::join!(
                    worker::tcp_rtt_us(&https, timeout),
                    worker::tcp_rtt_us(&http, timeout),
                    worker::tcp_rtt_us(&dns, timeout),
                );
                rtt = https.or(http).or(dns);
            }
            ProbeOutcome {
                id,
                rtt_us: rtt,
                dns: None,
            }
        });
    }

    for target in ["1.1.1.1:443", "1.0.0.1:443"] {
        let id = TargetId::new(TargetKind::Primary, target);
        set.spawn(async move {
            ProbeOutcome {
                id,
                rtt_us: worker::tcp_rtt_us(target, timeout).await,
                dns: None,
            }
        });
    }

    for server in resolvers.iter().copied() {
        let id = TargetId::dns(server.to_string());
        set.spawn(async move {
            match worker::dns_query(server, worker::net::DNS_NAME, timeout).await {
                Ok(answer) => ProbeOutcome {
                    id,
                    rtt_us: Some(answer.elapsed_us),
                    dns: Some((server, Some(answer))),
                },
                Err(_) => ProbeOutcome {
                    id,
                    rtt_us: None,
                    dns: Some((server, None)),
                },
            }
        });
    }

    for flow in games.iter().take(MAX_GAME_TARGETS) {
        let id = TargetId::game(flow.process.clone());
        let target = format!("{}:{}", flow.remote_ip, flow.remote_port);
        set.spawn(async move {
            ProbeOutcome {
                id,
                rtt_us: worker::tcp_rtt_us(&target, timeout).await,
                dns: None,
            }
        });
    }

    for (id, target) in custom.iter().take(MAX_CUSTOM_TARGETS) {
        let id = id.clone();
        let target = target.clone();
        set.spawn(async move {
            ProbeOutcome {
                id,
                rtt_us: worker::tcp_rtt_us(&target, timeout).await,
                dns: None,
            }
        });
    }

    let mut outcomes = Vec::new();
    while let Some(result) = set.join_next().await {
        if let Ok(outcome) = result {
            outcomes.push(outcome);
        }
    }
    outcomes
}

#[cfg(feature = "h3-canary")]
async fn trace_loop(tx: watch::Sender<CanaryState>) {
    const TRACE_INTERVAL: Duration = Duration::from_secs(15);

    let client = match worker::h3_client() {
        Ok(client) => client,
        Err(err) => {
            eprintln!("netd: HTTP/3 canary disabled: {err}");
            return;
        }
    };

    loop {
        if !tx.borrow().enabled {
            let mut rx = tx.subscribe();
            while !rx.borrow_and_update().enabled {
                if rx.changed().await.is_err() {
                    return;
                }
            }
            continue;
        }

        match worker::fetch_cf_trace_h3(&client).await {
            Ok(trace) => tx.send_modify(|state| {
                state.colo = trace.colo;
                state.asn = trace.asn;
                state.egress_ip = trace.ip;
                state.h3_rtt_ms = trace.h3_rtt_ms;
                state.generation = state.generation.wrapping_add(1);
            }),
            Err(err) => eprintln!("netd: HTTP/3 canary failed: {err}"),
        }
        sleep(TRACE_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn default_socket() -> PathBuf {
        PathBuf::from("/tmp/netd.sock")
    }

    #[test]
    fn defaults_to_foreground_on_the_default_socket() {
        assert_eq!(
            parse_args(args(&[]), default_socket()).unwrap(),
            Mode::Run(Options {
                socket: default_socket(),
                daemon: false,
                stop: false,
                config: None,
                log_file: None,
            })
        );
    }

    #[test]
    fn parses_daemon_socket_and_log_file() {
        assert_eq!(
            parse_args(
                args(&[
                    "-d",
                    "--socket",
                    "/tmp/custom.sock",
                    "--log-file",
                    "/tmp/custom.log",
                ]),
                default_socket(),
            )
            .unwrap(),
            Mode::Run(Options {
                socket: PathBuf::from("/tmp/custom.sock"),
                daemon: true,
                stop: false,
                config: None,
                log_file: Some(PathBuf::from("/tmp/custom.log")),
            })
        );
    }

    #[test]
    fn parses_stop_and_rejects_it_with_daemon() {
        assert_eq!(
            parse_args(args(&["--stop"]), default_socket()).unwrap(),
            Mode::Run(Options {
                socket: default_socket(),
                daemon: false,
                stop: true,
                config: None,
                log_file: None,
            })
        );
        assert!(parse_args(args(&["--daemon", "--stop"]), default_socket()).is_err());
    }

    #[test]
    fn parses_config_path() {
        assert_eq!(
            parse_args(args(&["--config", "/tmp/netprobe.toml"]), default_socket()).unwrap(),
            Mode::Run(Options {
                socket: default_socket(),
                daemon: false,
                stop: false,
                config: Some(PathBuf::from("/tmp/netprobe.toml")),
                log_file: None,
            })
        );
    }

    #[test]
    fn rejects_unknown_and_incomplete_flags() {
        assert!(parse_args(args(&["--nope"]), default_socket()).is_err());
        assert!(parse_args(args(&["--socket"]), default_socket()).is_err());
        assert!(parse_args(args(&["--config"]), default_socket()).is_err());
        assert!(parse_args(args(&["--log-file"]), default_socket()).is_err());
    }

    #[test]
    fn help_short_circuits() {
        assert_eq!(
            parse_args(args(&["-h"]), default_socket()).unwrap(),
            Mode::Help
        );
    }

    #[test]
    fn custom_targets_parse_labels_and_defaults() {
        let parsed = parse_custom_targets("cs2=1.2.3.4:27015, 9.9.9.9:443, bad");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, TargetId::game("cs2"));
        assert_eq!(parsed[0].1, "1.2.3.4:27015");
        assert_eq!(parsed[1].0, TargetId::game("9.9.9.9:443"));
    }
}
