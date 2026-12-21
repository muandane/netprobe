use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use net_core::{
    Baseline, BufferbloatReading, Delta, DriftReading, Finding, InterfaceReading, MtuReading,
    TargetId, TargetStats,
};

/// Largest accepted JSON frame. Prevents a malformed peer from forcing a
/// multi-gigabyte allocation.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Snapshot published by the daemon and consumed by the CLI and TUI.
///
/// Newer fields carry serde defaults so an older daemon's frames still parse.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonSnapshot {
    pub schema_version: u32,
    pub p50_us: u32,
    pub p95_us: u32,
    pub jitter_us: u32,
    pub loss_pct: f32,
    pub colo: String,
    pub asn: String,
    pub uptime_s: u64,
    pub seq: u64,
    pub canary_enabled: bool,
    pub h3_rtt_ms: Option<u32>,
    pub probes: Vec<ProbeSnapshot>,
    pub targets: Vec<TargetSnapshot>,
    pub resolvers: Vec<ResolverSnapshot>,
    pub findings: Vec<Finding>,
    pub interface: InterfaceReading,
    pub mtu: Option<MtuReading>,
    pub drift: Vec<DriftReading>,
    pub bufferbloat: Option<BufferbloatReading>,
    pub ab: Option<TestStatus>,
    pub export: ExportStatus,
}

impl Default for DaemonSnapshot {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            p50_us: 0,
            p95_us: 0,
            jitter_us: 0,
            loss_pct: 0.0,
            colo: "?".to_string(),
            asn: "?".to_string(),
            uptime_s: 0,
            seq: 0,
            canary_enabled: true,
            h3_rtt_ms: None,
            probes: Vec::new(),
            targets: Vec::new(),
            resolvers: Vec::new(),
            findings: Vec::new(),
            interface: InterfaceReading::default(),
            mtu: None,
            drift: Vec::new(),
            bufferbloat: None,
            ab: None,
            export: ExportStatus::default(),
        }
    }
}

pub const SCHEMA_VERSION: u32 = 2;

/// One ranked target with its window statistics and 5-minute reference.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TargetSnapshot {
    pub id: TargetId,
    pub stats: TargetStats,
    pub baseline: Option<Baseline>,
    pub delta: Option<Delta>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResolverSnapshot {
    pub label: String,
    pub protocol: String,
    pub p95_us: u32,
    pub consistency_pct: f32,
    pub best: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TestState {
    #[default]
    Idle,
    Running,
    Done,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TestStatus {
    pub label: String,
    pub state: TestState,
    pub elapsed_s: u64,
    pub duration_s: u64,
    pub baseline: Option<Baseline>,
    pub current: Option<TargetStats>,
    pub delta: Option<Delta>,
}

impl Default for TestStatus {
    fn default() -> Self {
        Self {
            label: String::new(),
            state: TestState::Idle,
            elapsed_s: 0,
            duration_s: 0,
            baseline: None,
            current: None,
            delta: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportState {
    #[default]
    Idle,
    Done,
    Failed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportStatus {
    pub path: String,
    pub state: ExportState,
    pub message: String,
}

/// Per-target statistics for one probe in the active set.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeSnapshot {
    /// Stable class: `primary`, `gateway`, or `dns`.
    pub kind: String,
    pub target: String,
    pub proto: String,
    pub attempts: u64,
    pub last_us: Option<u32>,
    pub p50_us: u32,
    pub p95_us: u32,
    pub loss_pct: f32,
}

/// Command sent from a client to the daemon over the same connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonCommand {
    Probe,
    Canary {
        enabled: bool,
    },
    StartTest {
        label: String,
        duration_secs: u64,
    },
    StopTest,
    ExportReport {
        path: String,
        redact: bool,
        export_dns_profile: bool,
    },
    Shutdown,
}

/// Write one length-prefixed JSON snapshot.
pub async fn write_snapshot<W>(writer: &mut W, snapshot: &DaemonSnapshot) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let payload = serde_json::to_vec(snapshot).map_err(io::Error::other)?;
    write_frame(writer, &payload).await
}

/// Read one length-prefixed JSON snapshot.
pub async fn read_snapshot<R>(reader: &mut R) -> io::Result<DaemonSnapshot>
where
    R: AsyncRead + Unpin,
{
    let payload = read_frame(reader).await?;
    serde_json::from_slice(&payload).map_err(io::Error::other)
}

/// Write one length-prefixed JSON command.
pub async fn write_command<W>(writer: &mut W, command: &DaemonCommand) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let payload = serde_json::to_vec(command).map_err(io::Error::other)?;
    write_frame(writer, &payload).await
}

/// Read one length-prefixed JSON command.
pub async fn read_command<R>(reader: &mut R) -> io::Result<DaemonCommand>
where
    R: AsyncRead + Unpin,
{
    let payload = read_frame(reader).await?;
    serde_json::from_slice(&payload).map_err(io::Error::other)
}

async fn write_frame<W>(writer: &mut W, payload: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame too large: {} bytes", payload.len()),
        ));
    }

    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

async fn read_frame<R>(reader: &mut R) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length: {len}"),
        ));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Connect to the daemon IPC endpoint. Unix uses a socket, Windows a pipe.
#[cfg(unix)]
pub async fn connect(
    endpoint: &std::path::Path,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin> {
    tokio::net::UnixStream::connect(endpoint).await
}

/// Connect to the daemon IPC endpoint. Unix uses a socket, Windows a pipe.
#[cfg(windows)]
pub async fn connect(
    endpoint: &std::path::Path,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin> {
    tokio::net::windows::named_pipe::ClientOptions::new()
        .open(std::ffi::OsStr::new(&pipe_path(endpoint)))
}

/// Map an endpoint path to a Windows named pipe name. A value that already
/// names a pipe is used unchanged.
#[cfg(any(windows, test))]
pub fn pipe_path(endpoint: &std::path::Path) -> String {
    let raw = endpoint.to_string_lossy();
    if raw.starts_with(r"\\.\pipe\") {
        return raw.into_owned();
    }

    let stem = endpoint
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("netd");
    format!(r"\\.\pipe\{stem}")
}

/// One client connection: stream snapshots out and commands in.
#[cfg(any(unix, windows))]
async fn serve_client<S>(
    stream: S,
    mut rx: tokio::sync::watch::Receiver<DaemonSnapshot>,
    commands: tokio::sync::mpsc::Sender<DaemonCommand>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (closed_tx, mut closed_rx) = tokio::sync::watch::channel(false);

    tokio::spawn(async move {
        loop {
            match read_command(&mut reader).await {
                Ok(command) => {
                    if commands.send(command).await.is_err() {
                        break;
                    }
                }
                Err(err) if is_disconnect(&err) => break,
                Err(err) => {
                    eprintln!("netd: command read failed: {err}");
                    break;
                }
            }
        }
        let _ = closed_tx.send(true);
    });

    loop {
        let snapshot = rx.borrow_and_update().clone();
        write_snapshot(&mut writer, &snapshot).await?;

        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
            }
            _ = closed_rx.changed() => return Ok(()),
        }
    }
}

fn is_disconnect(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
    )
}

#[cfg(unix)]
mod unix {
    use super::{serve_client, DaemonCommand, DaemonSnapshot};
    use std::io;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{mpsc, watch};

    /// Removes the socket when the server stops, including after an error.
    struct SocketFile(PathBuf);

    impl Drop for SocketFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Serve snapshots to every connected client.
    ///
    /// Each client receives the current snapshot, then every subsequent
    /// update. Slow clients skip intermediate values because the channel is a
    /// `watch` channel.
    pub async fn serve_unix(
        path: impl AsRef<Path>,
        rx: watch::Receiver<DaemonSnapshot>,
        commands: mpsc::Sender<DaemonCommand>,
    ) -> io::Result<()> {
        let path = path.as_ref();

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} exists and is not a socket", path.display()),
                    ));
                }
                match UnixStream::connect(path).await {
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!("another netd is listening on {}", path.display()),
                        ));
                    }
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "cannot connect to existing socket {}: {err}",
                                path.display()
                            ),
                        ));
                    }
                    Err(_) => std::fs::remove_file(path)?,
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let listener = UnixListener::bind(path)?;
        let _socket_file = SocketFile(path.to_path_buf());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

        loop {
            let (stream, _) = listener.accept().await?;
            let rx = rx.clone();
            let commands = commands.clone();
            tokio::spawn(async move {
                if let Err(err) = serve_client(stream, rx, commands).await {
                    if !matches!(
                        err.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::UnexpectedEof
                    ) {
                        eprintln!("netd: client disconnected: {err}");
                    }
                }
            });
        }
    }
}

#[cfg(unix)]
pub use unix::serve_unix;

#[cfg(windows)]
mod windows {
    use super::{pipe_path, serve_client, DaemonCommand, DaemonSnapshot};
    use std::ffi::OsStr;
    use std::io;
    use std::path::Path;
    use tokio::net::windows::named_pipe::ServerOptions;
    use tokio::sync::{mpsc, watch};

    /// Serve snapshots over a named pipe. The first instance enforces one
    /// daemon per pipe name; later instances accept concurrent clients.
    pub async fn serve_named_pipe(
        endpoint: impl AsRef<Path>,
        rx: watch::Receiver<DaemonSnapshot>,
        commands: mpsc::Sender<DaemonCommand>,
    ) -> io::Result<()> {
        let name = pipe_path(endpoint.as_ref());
        let name = OsStr::new(&name);
        let mut first = true;

        loop {
            let mut options = ServerOptions::new();
            if first {
                options.first_pipe_instance(true);
            }
            let server = options.create(name)?;
            first = false;
            server.connect().await?;

            let rx = rx.clone();
            let commands = commands.clone();
            tokio::spawn(async move {
                if let Err(err) = serve_client(server, rx, commands).await {
                    if !super::is_disconnect(&err) {
                        eprintln!("netd: client disconnected: {err}");
                    }
                }
            });
        }
    }
}

#[cfg(windows)]
pub use windows::serve_named_pipe;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio::sync::{mpsc, watch};

    fn snapshot() -> DaemonSnapshot {
        DaemonSnapshot {
            p50_us: 12_000,
            p95_us: 48_000,
            jitter_us: 3_500,
            loss_pct: 0.5,
            colo: "SJC".to_string(),
            asn: "13335".to_string(),
            uptime_s: 42,
            seq: 7,
            canary_enabled: true,
            h3_rtt_ms: Some(21),
            probes: vec![ProbeSnapshot {
                kind: "primary".to_string(),
                target: "1.1.1.1:443".to_string(),
                proto: "TCP".to_string(),
                attempts: 9,
                last_us: Some(11_000),
                p50_us: 11_500,
                p95_us: 20_000,
                loss_pct: 11.1,
            }],
            ..Default::default()
        }
    }

    #[cfg(unix)]
    fn temp_socket_path(label: &str) -> std::path::PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("netd-{label}-{}-{unique}.sock", std::process::id()))
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let (mut writer, mut reader) = duplex(1024);
        let expected = snapshot();

        let write = tokio::spawn(async move {
            write_snapshot(&mut writer, &expected).await.unwrap();
        });
        let actual = read_snapshot(&mut reader).await.unwrap();
        write.await.unwrap();

        assert_eq!(actual, snapshot());
    }

    #[test]
    fn pipe_path_maps_endpoints() {
        assert_eq!(
            pipe_path(std::path::Path::new(r"\\.\pipe\netd")),
            r"\\.\pipe\netd".to_string()
        );
        assert_eq!(
            pipe_path(std::path::Path::new("/run/user/501/netd.sock")),
            r"\\.\pipe\netd".to_string()
        );
    }

    #[tokio::test]
    async fn command_roundtrip() {
        for expected in [
            DaemonCommand::Probe,
            DaemonCommand::Canary { enabled: false },
            DaemonCommand::StartTest {
                label: "evening".to_string(),
                duration_secs: 30,
            },
            DaemonCommand::StopTest,
            DaemonCommand::ExportReport {
                path: "/tmp/report.json".to_string(),
                redact: true,
                export_dns_profile: false,
            },
            DaemonCommand::Shutdown,
        ] {
            let (mut writer, mut reader) = duplex(1024);
            let payload = expected.clone();

            let write = tokio::spawn(async move {
                write_command(&mut writer, &payload).await.unwrap();
            });
            let actual = read_command(&mut reader).await.unwrap();
            write.await.unwrap();

            assert_eq!(actual, expected);
        }
    }

    #[tokio::test]
    async fn rejects_oversized_frame_length() {
        let (mut writer, mut reader) = duplex(16);
        writer
            .write_all(&((MAX_FRAME_BYTES + 1) as u32).to_be_bytes())
            .await
            .unwrap();

        let err = read_snapshot(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_zero_length_frame() {
        let (mut writer, mut reader) = duplex(16);
        writer.write_all(&0u32.to_be_bytes()).await.unwrap();

        let err = read_snapshot(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_to_replace_a_regular_file() {
        let path = temp_socket_path("file");
        std::fs::write(&path, b"keep").unwrap();
        let (_tx, rx) = watch::channel(DaemonSnapshot::default());
        let (commands, _commands_rx) = mpsc::channel(4);

        let err = serve_unix(&path, rx, commands).await.unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_to_replace_a_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let path = temp_socket_path("symlink");
        let target = temp_socket_path("missing-target");
        symlink(&target, &path).unwrap();
        let (_tx, rx) = watch::channel(DaemonSnapshot::default());
        let (commands, _commands_rx) = mpsc::channel(4);

        let err = serve_unix(&path, rx, commands).await.unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_link(&path).unwrap(), target);
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replaces_a_stale_socket() {
        use std::os::unix::fs::FileTypeExt;
        use std::time::Duration;
        use tokio::net::UnixStream;

        let path = temp_socket_path("stale");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        drop(listener);
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_socket());

        let (tx, rx) = watch::channel(DaemonSnapshot::default());
        let (commands, _commands_rx) = mpsc::channel(4);
        let server_path = path.clone();
        let server = tokio::spawn(async move { serve_unix(&server_path, rx, commands).await });

        let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match UnixStream::connect(&path).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("server did not replace the stale socket");

        let initial = read_snapshot(&mut stream).await.unwrap();
        assert_eq!(initial, DaemonSnapshot::default());

        let expected = snapshot();
        tx.send(expected.clone()).unwrap();
        let updated = read_snapshot(&mut stream).await.unwrap();
        assert_eq!(updated, expected);

        server.abort();
        let _ = server.await;
        assert!(std::fs::symlink_metadata(&path).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_to_replace_a_live_socket() {
        let path = temp_socket_path("live");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (_tx, rx) = watch::channel(DaemonSnapshot::default());
        let (commands, _commands_rx) = mpsc::channel(4);

        let err = serve_unix(&path, rx, commands).await.unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(path.exists(), "serve_unix removed a live socket");
        drop(listener);
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serves_initial_and_updated_snapshots_over_unix_socket() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;
        use tokio::net::UnixStream;

        let path = temp_socket_path("serve");

        let (tx, rx) = watch::channel(DaemonSnapshot::default());
        let (commands, mut commands_rx) = mpsc::channel(4);
        let server_path = path.clone();
        let server = tokio::spawn(async move { serve_unix(&server_path, rx, commands).await });

        let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match UnixStream::connect(&path).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("server did not start");

        let mode = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                if mode == 0o600 {
                    break mode;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("socket mode was not set");
        assert_eq!(mode, 0o600);

        let initial = read_snapshot(&mut stream).await.unwrap();
        assert_eq!(initial, DaemonSnapshot::default());

        write_command(&mut stream, &DaemonCommand::Probe)
            .await
            .unwrap();
        assert_eq!(
            commands_rx.recv().await,
            Some(DaemonCommand::Probe),
            "client command did not reach the daemon"
        );

        let expected = snapshot();
        tx.send(expected.clone()).unwrap();
        let updated = read_snapshot(&mut stream).await.unwrap();
        assert_eq!(updated, expected);

        server.abort();
        let _ = server.await;
        assert!(!path.exists(), "server did not remove its socket");
    }
}
