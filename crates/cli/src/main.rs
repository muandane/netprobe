use net_core::{Redaction, Severity};
use netd::default_socket_path;
use netd::ipc::{
    connect, read_snapshot, write_command, DaemonCommand, DaemonSnapshot, ExportState, TestState,
    TestStatus,
};
use std::ffi::OsString;
use std::fmt::Write as FmtWrite;
use std::io::{self, Write as IoWrite};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{timeout, Instant};

const USAGE: &str = "\
Usage: netd-cli [COMMAND] [OPTIONS]

Commands:
  status              print the current snapshot (default)
  diag                probe, then print targets, resolvers, MTU, drift, and findings
  test                run an A/B window against the 5-minute baseline
  export              write a redacted JSON report
  tui                 open the terminal dashboard

Options:
      --socket PATH       IPC endpoint (default: $NETD_SOCKET or $XDG_RUNTIME_DIR/netd.sock)
      --json              print JSON instead of a text summary
  -w, --watch             keep printing snapshots (status only)
      --include-sensitive keep addresses and MACs in output
      --strict            diag exits non-zero on a critical finding
      --label NAME        test label (default: default)
      --seconds N         test duration (default: 30)
      --out FILE          export path (default: netprobe-report.json)
      --dns-profile       include the advisory DNS profile in the export
  -h, --help              show this help";

const DEFAULT_SECONDS: u64 = 30;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Command {
    Status,
    Diag { strict: bool },
    Test { label: String, seconds: u64 },
    Export { out: PathBuf, dns_profile: bool },
    Tui,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Options {
    socket: PathBuf,
    json: bool,
    watch: bool,
    include_sensitive: bool,
    command: Command,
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
    let mut socket = default_socket;
    let mut json = false;
    let mut watch = false;
    let mut include_sensitive = false;
    let mut strict = false;
    let mut label = String::from("default");
    let mut seconds = DEFAULT_SECONDS;
    let mut out = PathBuf::from("netprobe-report.json");
    let mut dns_profile = false;
    let mut subcommand: Option<String> = None;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => socket = PathBuf::from(args.next().ok_or("--socket needs a path")?),
            Some("--json") => json = true,
            Some("-w" | "--watch") => watch = true,
            Some("--include-sensitive") => include_sensitive = true,
            Some("--strict") => strict = true,
            Some("--label") => {
                label = args
                    .next()
                    .ok_or("--label needs a value")?
                    .to_string_lossy()
                    .into()
            }
            Some("--seconds") => {
                seconds = args
                    .next()
                    .ok_or("--seconds needs a value")?
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| "--seconds must be an integer".to_string())?;
            }
            Some("--out") => out = PathBuf::from(args.next().ok_or("--out needs a path")?),
            Some("--dns-profile") => dns_profile = true,
            Some("-h" | "--help") => return Ok(Mode::Help),
            Some(other) if !other.starts_with('-') => {
                if subcommand.is_some() {
                    return Err(format!("unexpected argument: {other}"));
                }
                subcommand = Some(other.to_string());
            }
            Some(other) => return Err(format!("unknown argument: {other}")),
            None => return Err(format!("invalid argument: {}", arg.to_string_lossy())),
        }
    }

    let command = match subcommand.as_deref() {
        None | Some("status") => Command::Status,
        Some("diag") => Command::Diag { strict },
        Some("test") => Command::Test { label, seconds },
        Some("export") => Command::Export { out, dns_profile },
        Some("tui") => Command::Tui,
        Some(other) => return Err(format!("unknown command: {other}")),
    };

    if watch && command != Command::Status {
        return Err("--watch only applies to status".to_string());
    }

    Ok(Mode::Run(Options {
        socket,
        json,
        watch,
        include_sensitive,
        command,
    }))
}

#[tokio::main]
async fn main() -> ExitCode {
    let mode = match parse_args(std::env::args_os().skip(1), default_socket_path()) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("netd-cli: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let Mode::Run(options) = mode else {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    };

    match run(options).await {
        Ok(code) => code,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("netd-cli: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(options: Options) -> io::Result<ExitCode> {
    if options.command == Command::Tui {
        netd_tui::run(options.socket).await?;
        return Ok(ExitCode::SUCCESS);
    }

    let mut stream = connect(&options.socket).await?;
    match options.command.clone() {
        Command::Status => status(&mut stream, &options).await,
        Command::Diag { strict } => diag(&mut stream, &options, strict).await,
        Command::Test { label, seconds } => test(&mut stream, &options, &label, seconds).await,
        Command::Export { out, dns_profile } => {
            export(&mut stream, &options, &out, dns_profile).await
        }
        Command::Tui => unreachable!("handled above"),
    }
}

async fn status<S>(stream: &mut S, options: &Options) -> io::Result<ExitCode>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if options.watch {
        loop {
            let snapshot = read_snapshot(stream).await?;
            print_status(&snapshot, options)?;
        }
    }

    let snapshot = read_snapshot(stream).await?;
    print_status(&snapshot, options)?;
    Ok(ExitCode::SUCCESS)
}

fn print_status(snapshot: &DaemonSnapshot, options: &Options) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();

    if options.json {
        let line = serde_json::to_string(snapshot).map_err(io::Error::other)?;
        writeln!(out, "{}", redact(&line, options))
    } else {
        writeln!(
            out,
            "p50 {:>7.2} ms  p95 {:>7.2} ms  jitter {:>6.2} ms  loss {:>5.1}%  colo {}",
            snapshot.p50_us as f64 / 1000.0,
            snapshot.p95_us as f64 / 1000.0,
            snapshot.jitter_us as f64 / 1000.0,
            snapshot.loss_pct,
            snapshot.colo,
        )
    }
}

/// Ask for one fresh probe, then print the next snapshot.
async fn diag<S>(stream: &mut S, options: &Options, strict: bool) -> io::Result<ExitCode>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut snapshot = read_snapshot(stream).await?;
    write_command(stream, &DaemonCommand::Probe).await?;

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, read_snapshot(stream)).await {
            Ok(Ok(next)) => {
                let fresh = next.seq > snapshot.seq;
                snapshot = next;
                if fresh {
                    break;
                }
            }
            _ => break,
        }
    }

    print_diag(&snapshot, options)?;
    let critical = snapshot
        .findings
        .iter()
        .any(|finding| finding.severity == Severity::Critical);
    Ok(if strict && critical {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn print_diag(snapshot: &DaemonSnapshot, options: &Options) -> io::Result<()> {
    if options.json {
        let text = serde_json::to_string_pretty(snapshot).map_err(io::Error::other)?;
        return writeln!(io::stdout().lock(), "{}", redact(&text, options));
    }

    let mut report = String::new();
    let _ = writeln!(report, "targets (best first)");
    for target in &snapshot.targets {
        let delta = target
            .delta
            .map(|delta| format!("  Δp95 {:+.1}ms", delta.p95_us / 1000.0))
            .unwrap_or_default();
        let _ = writeln!(
            report,
            "  {:<30} p50 {:>7.1}ms  p95 {:>7.1}ms  loss {:>5.1}%{delta}",
            target.id.to_string(),
            target.stats.p50_us as f32 / 1000.0,
            target.stats.p95_us as f32 / 1000.0,
            target.stats.loss_pct,
        );
    }

    let _ = writeln!(report, "resolvers");
    for resolver in &snapshot.resolvers {
        let _ = writeln!(
            report,
            "  {:<24} {:<4} p95 {:>7.1}ms  consistency {:>5.1}%{}",
            resolver.label,
            resolver.protocol,
            resolver.p95_us as f32 / 1000.0,
            resolver.consistency_pct,
            if resolver.best { "  best" } else { "" },
        );
    }

    let _ = writeln!(
        report,
        "mtu      largest ok {}, df failed at {}",
        snapshot
            .mtu
            .and_then(|mtu| mtu.largest_ok_mtu)
            .map(|mtu| mtu.to_string())
            .unwrap_or_else(|| "-".to_string()),
        snapshot
            .mtu
            .and_then(|mtu| mtu.df_failed_at)
            .map(|mtu| mtu.to_string())
            .unwrap_or_else(|| "-".to_string()),
    );
    let _ = writeln!(
        report,
        "interface {}  rssi {}  channel {}  ecn {}  qdisc {}",
        snapshot.interface.medium.as_str(),
        snapshot
            .interface
            .rssi_dbm
            .map(|value| format!("{value} dBm"))
            .unwrap_or_else(|| "-".to_string()),
        snapshot
            .interface
            .channel
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string()),
        match snapshot.interface.ecn {
            Some(true) => "on",
            Some(false) => "off",
            None => "-",
        },
        snapshot.interface.qdisc.as_deref().unwrap_or("-"),
    );

    for drift in &snapshot.drift {
        let _ = writeln!(
            report,
            "drift    {}: {} -> {}",
            drift.field, drift.from, drift.to
        );
    }

    let _ = writeln!(report, "findings");
    if snapshot.findings.is_empty() {
        let _ = writeln!(report, "  none");
    }
    for finding in &snapshot.findings {
        let _ = writeln!(
            report,
            "  [{:?}] {} ({}% confidence)",
            finding.severity,
            finding.code.as_str(),
            finding.confidence
        );
        for evidence in &finding.evidence {
            let _ = writeln!(report, "    {evidence}");
        }
        let _ = writeln!(report, "    fix: {}", finding.remediation);
    }

    write!(io::stdout().lock(), "{}", redact(&report, options))
}

async fn test<S>(
    stream: &mut S,
    options: &Options,
    label: &str,
    seconds: u64,
) -> io::Result<ExitCode>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // The daemon may still be streaming the previous test's finished status
    // when this command starts. Remember it so it is not mistaken for ours.
    let stale = match timeout(Duration::from_secs(5), read_snapshot(stream)).await {
        Ok(Ok(snapshot)) => snapshot.ab,
        _ => None,
    };

    write_command(
        stream,
        &DaemonCommand::StartTest {
            label: label.to_string(),
            duration_secs: seconds,
        },
    )
    .await?;

    let deadline = Instant::now() + Duration::from_secs(seconds + 15);

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "test did not finish in time",
            ));
        }

        let snapshot = match timeout(remaining, read_snapshot(stream)).await {
            Ok(snapshot) => snapshot?,
            Err(_) => {
                write_command(stream, &DaemonCommand::StopTest).await?;
                let snapshot = timeout(Duration::from_secs(3), read_snapshot(stream))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "test did not finish in time")
                    })??;
                if let Some(ab) = &snapshot.ab {
                    if test_finished(ab, stale.as_ref()) {
                        print_test(ab, options)?;
                        return Ok(ExitCode::SUCCESS);
                    }
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "test did not finish in time",
                ));
            }
        };

        if let Some(ab) = &snapshot.ab {
            if test_finished(ab, stale.as_ref()) {
                print_test(ab, options)?;
                return Ok(ExitCode::SUCCESS);
            }
        }
    }
}

/// A `Done` status counts only when it is not the one from before the test.
fn test_finished(status: &TestStatus, stale: Option<&TestStatus>) -> bool {
    status.state == TestState::Done && stale != Some(status)
}

fn print_test(status: &TestStatus, options: &Options) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();

    if options.json {
        let line = serde_json::to_string(status).map_err(io::Error::other)?;
        return writeln!(out, "{}", redact(&line, options));
    }

    writeln!(
        out,
        "test {} done in {}s of {}s",
        status.label, status.elapsed_s, status.duration_s
    )?;
    writeln!(
        out,
        "{:<8} {:>10} {:>10} {:>10}",
        "metric", "baseline", "current", "delta"
    )?;

    let baseline = status.baseline.unwrap_or_default();
    let current = status.current.unwrap_or_default();
    let delta = status.delta.unwrap_or_default();

    for (name, base, cur, change, unit) in [
        (
            "p50",
            baseline.p50_us,
            current.p50_us as f32,
            delta.p50_us,
            "ms",
        ),
        (
            "p95",
            baseline.p95_us,
            current.p95_us as f32,
            delta.p95_us,
            "ms",
        ),
        (
            "jitter",
            baseline.jitter_us,
            current.jitter_us as f32,
            delta.jitter_us,
            "ms",
        ),
        (
            "loss",
            baseline.loss_pct,
            current.loss_pct,
            delta.loss_pct,
            "%",
        ),
    ] {
        let scale = if unit == "ms" { 1000.0 } else { 1.0 };
        writeln!(
            out,
            "{name:<8} {:>10.1} {:>10.1} {:+10.1}",
            base / scale,
            cur / scale,
            change / scale
        )?;
    }

    let verdict = if delta.regressed {
        "regression"
    } else if delta.improved {
        "improvement"
    } else {
        "unchanged"
    };
    writeln!(out, "verdict  {verdict}")
}

async fn export<S>(
    stream: &mut S,
    options: &Options,
    out: &std::path::Path,
    dns_profile: bool,
) -> io::Result<ExitCode>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let path = out.to_string_lossy().to_string();
    write_command(
        stream,
        &DaemonCommand::ExportReport {
            path: path.clone(),
            redact: !options.include_sensitive,
            export_dns_profile: dns_profile,
        },
    )
    .await?;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "export did not finish in time",
            ));
        }

        let snapshot = match timeout(remaining, read_snapshot(stream)).await {
            Ok(snapshot) => snapshot?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "export did not finish in time",
                ))
            }
        };
        if snapshot.export.path != path || snapshot.export.state == ExportState::Idle {
            continue;
        }

        return match snapshot.export.state {
            ExportState::Done => {
                println!("wrote {path}");
                Ok(ExitCode::SUCCESS)
            }
            ExportState::Failed => {
                eprintln!("export failed: {}", snapshot.export.message);
                Ok(ExitCode::FAILURE)
            }
            ExportState::Idle => continue,
        };
    }
}

fn redact(text: &str, options: &Options) -> String {
    Redaction::new(!options.include_sensitive)
        .apply(text)
        .into_owned()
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
    fn defaults_to_status() {
        let Mode::Run(options) = parse_args(args(&[]), default_socket()).unwrap() else {
            panic!("expected run mode");
        };
        assert_eq!(options.command, Command::Status);
        assert_eq!(options.socket, default_socket());
        assert!(!options.json);
        assert!(!options.watch);
    }

    #[test]
    fn parses_each_subcommand_with_its_flags() {
        let Mode::Run(options) = parse_args(
            args(&["diag", "--strict", "--json", "--include-sensitive"]),
            default_socket(),
        )
        .unwrap() else {
            panic!("expected run mode");
        };
        assert_eq!(options.command, Command::Diag { strict: true });
        assert!(options.json);
        assert!(options.include_sensitive);

        let Mode::Run(options) = parse_args(
            args(&["test", "--label", "evening", "--seconds", "12"]),
            default_socket(),
        )
        .unwrap() else {
            panic!("expected run mode");
        };
        assert_eq!(
            options.command,
            Command::Test {
                label: "evening".to_string(),
                seconds: 12
            }
        );

        let Mode::Run(options) = parse_args(
            args(&["export", "--out", "/tmp/r.json", "--dns-profile"]),
            default_socket(),
        )
        .unwrap() else {
            panic!("expected run mode");
        };
        assert_eq!(
            options.command,
            Command::Export {
                out: PathBuf::from("/tmp/r.json"),
                dns_profile: true
            }
        );

        let Mode::Run(options) = parse_args(args(&["tui"]), default_socket()).unwrap() else {
            panic!("expected run mode");
        };
        assert_eq!(options.command, Command::Tui);
    }

    #[test]
    fn watch_only_applies_to_status() {
        assert!(parse_args(args(&["--watch", "diag"]), default_socket()).is_err());
        assert!(parse_args(args(&["status", "--watch"]), default_socket()).is_ok());
    }

    #[test]
    fn rejects_unknown_commands_and_missing_values() {
        assert!(parse_args(args(&["nope"]), default_socket()).is_err());
        assert!(parse_args(args(&["--socket"]), default_socket()).is_err());
        assert!(parse_args(args(&["--seconds", "many"]), default_socket()).is_err());
        assert!(parse_args(args(&["--nope"]), default_socket()).is_err());
    }

    #[test]
    fn help_short_circuits() {
        assert_eq!(
            parse_args(args(&["-h"]), default_socket()).unwrap(),
            Mode::Help
        );
    }

    #[test]
    fn sensitive_output_is_opt_in() {
        let Mode::Run(options) = parse_args(args(&[]), default_socket()).unwrap() else {
            panic!("expected run mode");
        };
        assert_eq!(redact("peer 203.0.113.7", &options), "peer 203.0.x.x");

        let Mode::Run(options) =
            parse_args(args(&["--include-sensitive"]), default_socket()).unwrap()
        else {
            panic!("expected run mode");
        };
        assert_eq!(redact("peer 203.0.113.7", &options), "peer 203.0.113.7");
    }

    #[test]
    fn a_stale_finished_status_is_not_mistaken_for_the_new_one() {
        let stale = TestStatus {
            label: "tui".to_string(),
            state: TestState::Done,
            elapsed_s: 30,
            duration_s: 30,
            ..Default::default()
        };
        assert!(!test_finished(&stale, Some(&stale)));

        let running = TestStatus {
            state: TestState::Running,
            elapsed_s: 12,
            ..stale.clone()
        };
        assert!(!test_finished(&running, Some(&stale)));

        let fresh = TestStatus {
            label: "after-channel".to_string(),
            ..stale.clone()
        };
        assert!(test_finished(&fresh, Some(&stale)));
        assert!(test_finished(&fresh, None));
    }
}
