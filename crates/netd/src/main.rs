mod probe;

use net_core::{backoff_jitter, RingBuffer, Sample};
#[cfg(windows)]
use netd::ipc::serve_named_pipe as serve;
#[cfg(unix)]
use netd::ipc::serve_unix as serve;
use netd::ipc::{DaemonCommand, DaemonSnapshot, ProbeSnapshot};
use std::ffi::OsString;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, Instant};

const WINDOW: usize = 64;
const PROBE_TIMEOUT: Duration = Duration::from_millis(750);
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(8);

const USAGE: &str = "\
Usage: netd [OPTIONS]

  -d, --daemon         run in the background and exit
      --stop           stop the daemon listening on the endpoint
      --socket PATH    IPC endpoint (default: $NETD_SOCKET or $XDG_RUNTIME_DIR/netd.sock)
      --log-file PATH  background stderr log (default: <socket>.log)
  -h, --help           show this help";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    socket: PathBuf,
    daemon: bool,
    stop: bool,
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
    h3_rtt_ms: Option<u32>,
    enabled: bool,
}

impl Default for CanaryState {
    fn default() -> Self {
        Self {
            colo: "?".to_string(),
            asn: "?".to_string(),
            h3_rtt_ms: None,
            enabled: true,
        }
    }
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

    if options.daemon {
        return spawn_background(&options);
    }

    run(options.socket).await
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

fn spawn_background(options: &Options) -> io::Result<()> {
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
    println!("  log       {}", log_path.display());
    Ok(())
}

async fn run(socket: PathBuf) -> io::Result<()> {
    let (snapshot_tx, snapshot_rx) = watch::channel(DaemonSnapshot::default());
    let (command_tx, command_rx) = mpsc::channel(8);
    let (canary_tx, canary_rx) = watch::channel(CanaryState::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    #[cfg(feature = "h3-canary")]
    tokio::spawn(trace_loop(canary_tx.clone()));

    let probe_task = tokio::spawn(probe_loop(
        snapshot_tx,
        canary_rx,
        canary_tx,
        command_rx,
        shutdown_tx,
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

async fn probe_loop(
    tx: watch::Sender<DaemonSnapshot>,
    canary_rx: watch::Receiver<CanaryState>,
    canary_tx: watch::Sender<CanaryState>,
    mut commands: mpsc::Receiver<DaemonCommand>,
    shutdown: watch::Sender<bool>,
) {
    let started = Instant::now();
    let gateway = probe::default_gateway();
    let mut ring = RingBuffer::<WINDOW>::new();
    let mut target_rings: [RingBuffer<WINDOW>; probe::ProbeKind::COUNT] =
        std::array::from_fn(|_| RingBuffer::new());
    let mut attempts = [0u64; probe::ProbeKind::COUNT];
    let mut last = [None; probe::ProbeKind::COUNT];
    let mut seq = 0u64;
    let mut failures = 0u32;
    let mut delay = Duration::ZERO;
    let mut commands_open = true;

    loop {
        let pause = sleep(delay);
        tokio::pin!(pause);

        loop {
            tokio::select! {
                _ = &mut pause => break,
                command = commands.recv(), if commands_open => match command {
                    Some(DaemonCommand::Probe) => break,
                    Some(DaemonCommand::Canary { enabled }) => {
                        canary_tx.send_modify(|state| state.enabled = enabled);
                    }
                    Some(DaemonCommand::Shutdown) => {
                        shutdown.send_replace(true);
                    }
                    None => commands_open = false,
                }
            }
        }

        let round = probe::probe_round(gateway, PROBE_TIMEOUT).await;
        let rtt_us = round.first_reply();
        ring.push(Sample { seq, rtt_us });

        for (kind, rtt) in &round.results {
            let index = kind.index();
            attempts[index] += 1;
            last[index] = *rtt;
            target_rings[index].push(Sample { seq, rtt_us: *rtt });
        }

        let stats = ring.snapshot();
        let canary = canary_rx.borrow().clone();
        let _ = tx.send(DaemonSnapshot {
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
            probes: probe_rows(gateway, &target_rings, &attempts, &last),
        });
        seq = seq.wrapping_add(1);

        delay = if rtt_us.is_some() {
            failures = 0;
            PROBE_INTERVAL
        } else {
            failures = failures.saturating_add(1);
            backoff_jitter(failures, Duration::from_millis(500)).min(MAX_BACKOFF)
        };
    }
}

fn probe_rows(
    gateway: Option<IpAddr>,
    rings: &[RingBuffer<WINDOW>; probe::ProbeKind::COUNT],
    attempts: &[u64; probe::ProbeKind::COUNT],
    last: &[Option<u32>; probe::ProbeKind::COUNT],
) -> Vec<ProbeSnapshot> {
    probe::ProbeKind::ALL
        .into_iter()
        .filter(|kind| *kind != probe::ProbeKind::Gateway || gateway.is_some())
        .map(|kind| {
            let index = kind.index();
            let stats = rings[index].snapshot();
            ProbeSnapshot {
                kind: kind.label().to_string(),
                target: kind.target(gateway),
                proto: kind.proto().to_string(),
                attempts: attempts[index],
                last_us: last[index],
                p50_us: stats.p50_us,
                p95_us: stats.p95_us,
                loss_pct: stats.loss_pct,
            }
        })
        .collect()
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
                state.h3_rtt_ms = trace.h3_rtt_ms;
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
                log_file: None,
            })
        );
        assert!(parse_args(args(&["--daemon", "--stop"]), default_socket()).is_err());
    }

    #[test]
    fn rejects_unknown_and_incomplete_flags() {
        assert!(parse_args(args(&["--nope"]), default_socket()).is_err());
        assert!(parse_args(args(&["--socket"]), default_socket()).is_err());
        assert!(parse_args(args(&["--log-file"]), default_socket()).is_err());
    }

    #[test]
    fn help_short_circuits() {
        assert_eq!(
            parse_args(args(&["-h"]), default_socket()).unwrap(),
            Mode::Help
        );
    }
}
