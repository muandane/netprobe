//! Platform IPC client for the daemon snapshot stream.
//!
//! Unix uses a Unix domain socket. Windows uses a named pipe.

use netd::ipc::{connect, read_snapshot, write_command, DaemonCommand, DaemonSnapshot};
use std::io;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::sync::watch;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Connecting,
    Connected,
    Disconnected(String),
}

#[derive(Clone, Debug, Default)]
pub struct Feed {
    pub status: Status,
    pub snapshot: Option<DaemonSnapshot>,
}

/// Latest command the UI asked to send. The sequence number lets a fresh
/// connection skip commands that an earlier connection already delivered.
#[derive(Clone, Debug, Default)]
pub struct CommandSlot {
    pub seq: u64,
    pub command: Option<DaemonCommand>,
}

pub fn default_endpoint() -> PathBuf {
    std::env::var_os("NETD_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(netd::default_socket_path)
}

/// Keep one connection open, publish snapshots into `feed`, and forward the
/// latest UI command over the write half.
pub async fn run(
    endpoint: PathBuf,
    feed: watch::Sender<Feed>,
    commands: watch::Receiver<CommandSlot>,
) {
    loop {
        match connect(&endpoint).await {
            Ok(stream) => {
                feed.send_modify(|feed| feed.status = Status::Connected);
                let (mut reader, writer) = tokio::io::split(stream);
                let writer_task = tokio::spawn(write_commands(writer, commands.clone()));

                loop {
                    match read_snapshot(&mut reader).await {
                        Ok(snapshot) => feed.send_modify(|feed| feed.snapshot = Some(snapshot)),
                        Err(err) => {
                            writer_task.abort();
                            let reason = if err.kind() == io::ErrorKind::UnexpectedEof {
                                "netd closed the connection".to_string()
                            } else {
                                err.to_string()
                            };
                            feed.send_modify(|feed| feed.status = Status::Disconnected(reason));
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                feed.send_modify(|feed| feed.status = Status::Disconnected(err.to_string()))
            }
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn write_commands<W>(mut writer: W, mut commands: watch::Receiver<CommandSlot>)
where
    W: AsyncWrite + Unpin,
{
    let mut sent = commands.borrow_and_update().seq;

    while commands.changed().await.is_ok() {
        let slot = commands.borrow_and_update().clone();
        if let Some(command) = next_command(&slot, &mut sent) {
            if write_command(&mut writer, &command).await.is_err() {
                return;
            }
        }
    }
}

/// One command per sequence number. Returns `None` for a replayed slot or a
/// slot with no command, and still advances the sequence.
fn next_command(slot: &CommandSlot, sent: &mut u64) -> Option<DaemonCommand> {
    if slot.seq <= *sent {
        return None;
    }
    *sent = slot.seq;
    slot.command.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_command_skips_replayed_slots() {
        let mut sent = 3;
        let old = CommandSlot {
            seq: 3,
            command: Some(DaemonCommand::Canary { enabled: false }),
        };
        assert_eq!(next_command(&old, &mut sent), None);

        let new = CommandSlot {
            seq: 4,
            command: Some(DaemonCommand::Probe),
        };
        assert_eq!(next_command(&new, &mut sent), Some(DaemonCommand::Probe));
        assert_eq!(sent, 4);

        let empty = CommandSlot {
            seq: 5,
            command: None,
        };
        assert_eq!(next_command(&empty, &mut sent), None);
        assert_eq!(sent, 5);
    }

    #[test]
    fn parses_current_snapshot_json() {
        let json = r#"{
            "p50_us": 12000, "p95_us": 48000, "jitter_us": 3500,
            "loss_pct": 0.5, "colo": "SJC", "asn": "13335", "uptime_s": 42,
            "seq": 7, "canary_enabled": false, "h3_rtt_ms": 21,
            "probes": [{
                "kind": "primary",
                "target": "1.1.1.1:443", "proto": "TCP", "attempts": 9,
                "last_us": 11000, "p50_us": 11500, "p95_us": 20000,
                "loss_pct": 11.1
            }]
        }"#;

        let snapshot: DaemonSnapshot = serde_json::from_str(json).unwrap();
        assert_eq!(snapshot.p50_us, 12_000);
        assert_eq!(snapshot.colo, "SJC");
        assert_eq!(snapshot.asn, "13335");
        assert_eq!(snapshot.uptime_s, 42);
        assert_eq!(snapshot.seq, 7);
        assert!(!snapshot.canary_enabled);
        assert_eq!(snapshot.h3_rtt_ms, Some(21));
        assert_eq!(snapshot.probes.len(), 1);
        assert_eq!(snapshot.probes[0].kind, "primary");
        assert_eq!(snapshot.probes[0].target, "1.1.1.1:443");
        assert_eq!(snapshot.probes[0].attempts, 9);
        assert_eq!(snapshot.probes[0].p95_us, 20_000);
    }

    #[test]
    fn older_snapshot_json_gets_defaults() {
        let json = r#"{
            "p50_us": 1, "p95_us": 2, "jitter_us": 3,
            "loss_pct": 0.0, "colo": "SJC"
        }"#;

        let snapshot: DaemonSnapshot = serde_json::from_str(json).unwrap();
        assert_eq!(snapshot.colo, "SJC");
        assert_eq!(snapshot.asn, "?");
        assert_eq!(snapshot.uptime_s, 0);
        assert_eq!(snapshot.seq, 0);
        assert!(snapshot.canary_enabled);
        assert_eq!(snapshot.h3_rtt_ms, None);
        assert!(snapshot.probes.is_empty());
    }

    #[test]
    fn probe_without_kind_still_parses() {
        let probe: netd::ipc::ProbeSnapshot =
            serde_json::from_str(r#"{"target": "1.1.1.1:443"}"#).unwrap();
        assert_eq!(probe.kind, "");
        assert_eq!(probe.target, "1.1.1.1:443");
        assert_eq!(probe.attempts, 0);
    }
}
