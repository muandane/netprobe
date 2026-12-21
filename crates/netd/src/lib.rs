#![forbid(unsafe_code)]
//! Local daemon support for `netd`.
//!
//! The IPC protocol is a 4-byte big-endian length followed by a JSON
//! [`ipc::DaemonSnapshot`]. The transport is a Unix domain socket on Unix.

pub mod ipc;

use std::path::PathBuf;

/// Default IPC endpoint shared by the daemon, CLI, and TUI.
///
/// Uses `$XDG_RUNTIME_DIR/netd.sock` when available, otherwise
/// `$TMPDIR/netd.sock`. On Windows the path maps to a named pipe named after
/// its file stem. Set `NETD_SOCKET` to override it.
pub fn default_socket_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(dir).join("netd.sock");
    }
    std::env::temp_dir().join("netd.sock")
}
