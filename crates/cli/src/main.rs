use netd::default_socket_path;
use netd::ipc::{connect, read_snapshot, DaemonSnapshot};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
Usage: netd-cli [--socket PATH] [--watch] [--json]

  -w, --watch    keep printing snapshots as the daemon updates them
      --json     print one JSON object per snapshot
      --socket   IPC endpoint (default: $NETD_SOCKET or $XDG_RUNTIME_DIR/netd.sock)
  -h, --help     show this help";

#[tokio::main]
async fn main() -> ExitCode {
    let mut socket = std::env::var_os("NETD_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    let mut watch = false;
    let mut json = false;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-w" | "--watch" => watch = true,
            "--json" => json = true,
            "--socket" => match args.next() {
                Some(path) => socket = PathBuf::from(path),
                None => return usage_error("--socket needs a path"),
            },
            "-h" | "--help" => return finish(write_help(io::stdout().lock())),
            other => return usage_error(&format!("unknown argument: {other}")),
        }
    }

    let result = if watch {
        watch_loop(&socket, json).await
    } else {
        once(&socket, json).await
    };

    finish(result)
}

fn finish(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("netd-cli: {err}");
            ExitCode::FAILURE
        }
    }
}

fn write_help(mut out: impl Write) -> io::Result<()> {
    writeln!(out, "{USAGE}")
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("netd-cli: {message}\n\n{USAGE}");
    ExitCode::from(2)
}

async fn once(socket: &Path, json: bool) -> io::Result<()> {
    let mut stream = connect(socket).await?;
    let snapshot = read_snapshot(&mut stream).await?;
    print_snapshot(&snapshot, json)
}

async fn watch_loop(socket: &Path, json: bool) -> io::Result<()> {
    let mut waiting_announced = false;

    loop {
        match connect(socket).await {
            Ok(mut stream) => {
                waiting_announced = false;
                loop {
                    match read_snapshot(&mut stream).await {
                        Ok(snapshot) => print_snapshot(&snapshot, json)?,
                        Err(err) => {
                            eprintln!("netd-cli: disconnected: {err}");
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                if !waiting_announced {
                    eprintln!("netd-cli: waiting for netd on {}: {err}", socket.display());
                    waiting_announced = true;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn print_snapshot(snapshot: &DaemonSnapshot, json: bool) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if json {
        let line = serde_json::to_string(snapshot).map_err(io::Error::other)?;
        writeln!(out, "{line}")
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

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipe;

    impl Write for BrokenPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn help_writes_usage() {
        let mut out = Vec::new();
        write_help(&mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), format!("{USAGE}\n"));
    }

    #[test]
    fn broken_pipe_on_help_is_success() {
        let err = write_help(BrokenPipe).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(finish(Err(err)), ExitCode::SUCCESS);
    }
}
