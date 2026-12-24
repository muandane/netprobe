# netprobe

A local network diagnostics tool for the terminal. A daemon probes latency to your gateway, DNS resolvers, Cloudflare, and the apps using your network. It keeps rolling statistics, ranks the paths, classifies likely causes, and serves snapshots over local IPC. A CLI and a `ratatui` dashboard read those snapshots.

netprobe does not proxy traffic, intercept TLS, capture packets, or load a kernel driver. It needs no server or account.

## Install

netprobe requires Rust 1.85 or newer. Run these from the repository root:

```sh
cargo install --path crates/netd --locked
cargo install --path crates/cli --locked
cargo install --path crates/tui --locked
```

From the Git repository:

```sh
cargo install --git https://github.com/muandane/netprobe netd --locked
cargo install --git https://github.com/muandane/netprobe netd-cli --locked
cargo install --git https://github.com/muandane/netprobe netd-tui --locked
```

Add `--features h3-canary` to the `netd` install to enable the HTTP/3 canary. Without it, the canary has no data and `colo` stays `?`.

The commands are `netd`, `netd-cli`, and `netd-tui`. There are no prebuilt artifacts or CI workflows yet, so cargo builds from source.

## Run

Start the daemon first:

```sh
netd
```

Then use a client in another terminal:

```sh
netd-cli status
netd-cli diag
netd-tui
```

Inside the workspace, use `cargo run -p netd`, `cargo run -p netd-cli`, and `cargo run -p netd-tui`.

The clients read from a running daemon. They do not probe on their own. The daemon runs in the foreground and logs only errors. Press Ctrl-C or send SIGTERM. The daemon removes its socket when it exits.

To leave the daemon running in the background:

```sh
netd --daemon
```

The command starts a background copy of `netd` and redirects its stderr to `<socket>.log` unless `--log-file` is set. It prints the PID and paths, then exits. Stop it with `netd --stop` or `kill -TERM <pid>`. `--stop` sends a shutdown command over IPC and waits up to 2 seconds. It exits 0 with a note when nothing is listening.

All three programs accept `--socket PATH`. You can also set `NETD_SOCKET` once for every process.

```sh
netd --socket /tmp/netprobe.sock
netd-tui --socket /tmp/netprobe.sock
netd-cli --socket /tmp/netprobe.sock status
```

## CLI commands

```sh
netd-cli status [--json] [--watch]
netd-cli diag [--strict] [--json]
netd-cli test [--label NAME] [--seconds N]
netd-cli export [--out FILE] [--dns-profile]
netd-cli tui
```

| Command | Effect |
| --- | --- |
| `status` | Print the current snapshot. `--watch` keeps printing updates. |
| `diag` | Force a probe, then print targets, resolvers, MTU, interface posture, drift, and findings. `--strict` exits non-zero on a critical finding. |
| `test` | Run a labeled A/B window and print the delta against the 5-minute baseline when it finishes. |
| `export` | Write the advisory JSON report. `--dns-profile` adds the best resolver as a profile. |
| `tui` | Open the dashboard. |

Output that contains addresses is redacted by default. IPv4 keeps its first two octets, IPv6 keeps its first two hextets, and MACs keep the vendor prefix. Pass `--include-sensitive` to print the raw values.

## TUI

`netd-tui` opens on the Graph tab. The tabs are `1` Overview, `2` Activity, `3` Graph, and `4` Health.

| Key | Action |
| --- | --- |
| `1`-`4` | Switch tab |
| `r` | Force a probe now |
| `c` | Toggle the canary probe and its graph series |
| `t` | Start or stop a 30-second A/B test |
| `d` | Export a redacted diagnostic report |
| `e` | Export the snapshot and 5-minute baseline as JSON |
| `h` | Toggle help |
| `q` | Quit |

The Graph tab has a flat, borderless layout. The main panel mirrors RTT above a zero baseline and the selected lower series below it. The lower series is canary delta when available, then loss, then jitter. It shows the current value, a 2-second average, and the peak.

A second panel tracks probe lifecycle and timeout rate. The middle strip covers observed health, the QUIC canary, and the Cloudflare edge. The bottom split holds path RTT bars, the best resolver, and one row per target with a 5-minute delta. A one-line strip shows a running A/B test or the current findings.

The IPC reader runs on its own task. The UI polls it every 200 ms, so drawing never waits on the network.

## Configuration

| Variable | Purpose |
| --- | --- |
| `NETD_SOCKET` | IPC endpoint shared by all three programs |
| `NETPROBE_CONFIG` | Config file for `netd` (see below) |
| `NETPROBE_RESOLVERS` | Extra DNS servers, comma-separated as `ip` or `ip:port` |
| `NETPROBE_TARGETS` | Extra probes, comma-separated as `label=host:port` or `host:port` |
| `NETPROBE_ALLOW` | Only correlate processes whose name contains one of these values |
| `NETPROBE_BLOCK` | Extra process names to exclude from correlation |
| `NETPROBE_SOCKET_LIMIT` | Maximum correlated probe targets, default 8 |

### Config file

`netd` reads a TOML config file when one is present. `--config PATH` wins, then `$NETPROBE_CONFIG`, then `$XDG_CONFIG_HOME/netprobe/config.toml`, then `~/.config/netprobe/config.toml`. A missing default file is fine. A missing or invalid explicit file stops the daemon from starting. Unknown keys are rejected.

```toml
probe_interval_secs = 2
probe_timeout_ms = 750
max_resolvers = 4
resolvers = ["9.9.9.9", "1.1.1.1:5353"]
targets = ["cs2=1.2.3.4:27015", "9.9.9.9:443"]

[filter]
allow = ["cs2", "spotify"]
block = ["qbittorrent"]
limit = 8
```

`probe_interval_secs`, `probe_timeout_ms`, and `max_resolvers` must be at least 1. Resolver entries are `ip` (port 53 assumed) or `ip:port`. Target entries are `host:port` or `label=host:port`, the same shape as `NETPROBE_TARGETS`.

In `[filter]`, `allow` matches process names by case-insensitive substring, and `block` adds names to the built-in exclusions (`mDNSResponder`, `rapportd`, `identityservicesd`). A non-empty `allow` list restricts correlation to matching processes only. `limit` caps how many correlated flows are kept.

Environment variables override the file setting by setting. `NETPROBE_ALLOW`, `NETPROBE_SOCKET_LIMIT`, and `NETPROBE_TARGETS` replace the file value. `NETPROBE_BLOCK` adds to it. Resolvers from the file and from `NETPROBE_RESOLVERS` both apply, after the system resolvers.

## Measurements

| Area | What netprobe records |
| --- | --- |
| Probes | Gateway, `1.1.1.1:443`, `1.0.0.1:443`, up to four DNS resolvers, the HTTP/3 canary, up to three correlated app endpoints, and configured targets. They run concurrently with bounded timeouts. |
| Per-target stats | 64-sample windows with p50, p95, p99, RFC 3550 jitter, median absolute deviation of consecutive deltas, loss, sample count, and last RTT. |
| Baselines | 300 points, about 5 minutes, with p50, p95, jitter, and loss deltas plus improvement and regression flags. |
| Ranking | Loss first, then jitter, then p95. The result is advisory. |
| Resolver racing | UDP answer time and answer consistency against the first reference answer. Resolvers rank by consistency, then speed. |
| Interface posture | Wi-Fi or Ethernet, RSSI and channel where exposed, ECN, and qdisc. MTU has its own row. |
| MTU canary | A bounded DF-bit ping search, refreshed every 5 minutes when plain ICMP works. |
| Drift | Changes in egress IP, ASN, or Cloudflare colo during a session. |
| Socket correlation | Remote endpoint to process mapping for extra probe targets, read from the OS socket table. |
| Bufferbloat | Interface byte deltas compared with RTT change while the link is busy. |
| A/B tests | Labeled windows compared against the baseline captured at start, with results appended to the rollup. |
| Classifier | `gateway_spike`, `wifi_contention`, `dns_slow_or_unstable`, `mtu_blackhole`, `isp_peering_degradation`, `route_or_nat_drift`, and `bufferbloat_suspect`. Each finding has severity, confidence, evidence, and remediation. |

## Safety model

netprobe never steers or proxies traffic. There is no TUN or TAP device, no SOCKS or HTTP proxy, no WireGuard relay, no TLS interception, no kernel driver, and no process memory or DLL injection. Socket tables are read-only. DNS and routing recommendations are advisory; netprobe does not change system settings.

## Platform limits

| Area | Limit |
| --- | --- |
| ICMP | Goes through the system `ping` command. netprobe opens no raw sockets. If `ping` is missing or blocked, ICMP probes and MTU discovery are unavailable while TCP and DNS still work. |
| DNS transports | Racing uses plain UDP to port 53. DoH and DoT are not implemented, so a resolver must answer UDP to be ranked. |
| Wi-Fi telemetry | macOS needs `airport` or a privileged `wdutil` for RSSI and channel, so those fields are often missing. Linux reads `/proc/net/wireless` and `iw`. Windows reads `netsh wlan`. |
| Queue posture | Qdisc and CAKE detection is Linux-only through `tc`. ECN detection is best effort everywhere. |
| Socket correlation | Degrades to a status message when the OS command is missing or restricted. Correlated app probes use TCP reachability RTT, not the app's own protocol RTT. |
| History | A/B results go to a bounded NDJSON rollup next to the socket. SQLite is not used. |
| Windows | The workspace type-checks for `x86_64-pc-windows-gnu` but has not been run on Windows in this repository. |

The Windows check is:

```sh
rustup target add x86_64-pc-windows-gnu
cargo check --workspace --target x86_64-pc-windows-gnu
```

## IPC protocol

The daemon writes a 4-byte big-endian length, then a JSON snapshot. A minimal snapshot is:

```json
{"p50_us":12000,"p95_us":48000,"jitter_us":3500,"loss_pct":0.5,"colo":"SJC"}
```

The full current shape adds `schema_version`, `asn`, `uptime_s`, `seq`, `canary_enabled`, `h3_rtt_ms`, `probes`, `targets`, `resolvers`, `findings`, `interface`, `mtu`, `drift`, `bufferbloat`, `ab`, and `export`. Missing fields fall back to defaults, so older frames still parse.

Unix uses a Unix domain socket. Windows uses a named pipe, with the endpoint path mapped to `\\.\pipe\<file stem>`.

The reader rejects a frame larger than 1 MiB before allocating its buffer. On Unix, the daemon sets the socket mode to `0600` after binding and removes the socket when it exits.

A client may send the same framing back with a command:

```json
{"cmd":"probe"}
{"cmd":"canary","enabled":false}
{"cmd":"start_test","label":"evening","duration_secs":30}
{"cmd":"stop_test"}
{"cmd":"export_report","path":"/tmp/report.json","redact":true,"export_dns_profile":true}
{"cmd":"shutdown"}
```

## Layout

| Crate | Purpose |
| --- | --- |
| `crates/net-core` | Ring buffers, target telemetry, baselines, ranking, classifier, redaction |
| `crates/worker` | Probes, resolver racing, interface posture, socket correlation, Cloudflare trace |
| `crates/netd` | Daemon state, IPC, A/B runner, rollup, export |
| `crates/cli` | `netd-cli` commands and reports |
| `crates/tui` | `netd-tui` dashboard |

## Test

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

## Build notes

`.cargo/config.toml` has the linker settings for x86_64 Linux and macOS. The target `rustflags` also pass `--cfg reqwest_unstable`, which reqwest needs for HTTP/3. `sccache` is optional. Install it and uncomment the `rustc-wrapper` line to enable caching.

## License

MIT. See [LICENSE](LICENSE).
