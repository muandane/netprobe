# netprobe

A local network diagnostics tool with a daemon, CLI, and terminal dashboard. It samples latency to the gateway, DNS resolvers, Cloudflare, and correlated application endpoints, keeps rolling windows, classifies likely causes, and publishes snapshots over local IPC. It sends no traffic through a proxy and captures no packets. No server or account is needed.

## Install

Requires Rust 1.85 or newer.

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

For the HTTP/3 canary build of the daemon:

```sh
cargo install --path crates/netd --features h3-canary --locked
```

The installed commands are `netd`, `netd-cli`, and `netd-tui`. There are no prebuilt artifacts or CI workflows yet, so cargo builds from source.

## Run

Start the daemon first.

```sh
netd
```

Then use a client from another terminal.

```sh
netd-cli status
netd-cli diag
netd-tui
```

Inside the workspace, use `cargo run -p netd`, `cargo run -p netd-cli`, and `cargo run -p netd-tui`.

The clients read from a running daemon and do not probe on their own. The daemon runs in the foreground and logs only errors. Press Ctrl-C or send SIGTERM to stop it. It removes its socket on the way out.

To leave the daemon running in the background:

```sh
netd --daemon
```

That re-executes `netd` with the same endpoint, redirects its stderr to `<socket>.log` unless `--log-file` is set, prints the PID and paths, and exits. Stop it with `netd --stop` on the same endpoint, or with `kill -TERM <pid>`. `--stop` asks the daemon to shut down over IPC and waits up to 2 seconds. It prints a note and exits 0 when nothing is listening.

To use another endpoint, pass `--socket` to `netd`, `netd-cli`, or `netd-tui`, or set `NETD_SOCKET` in every process.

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

`status` prints the current snapshot. `diag` forces a probe and prints targets, resolvers, MTU, interface posture, drift, and findings. `--strict` exits non-zero when a critical finding exists. `test` starts an A/B window and prints the delta against the 5-minute baseline when it finishes. `export` writes the advisory JSON report, redacted unless `--include-sensitive` is passed. `--dns-profile` adds the best resolver as an advisory profile. `tui` opens the dashboard.

Output that contains addresses is redacted by default. IPv4 keeps its first two octets, IPv6 keeps its first two hextets, and MACs keep the vendor prefix. Pass `--include-sensitive` to see the raw values.

## TUI keys

The dashboard opens on the Graph tab. Tabs are `1` Overview, `2` Activity, `3` Graph, and `4` Health.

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

The Graph tab mirrors the RTT series above a zero baseline and the selected lower series below it. The lower series is the QUIC canary delta when it has data, otherwise loss, otherwise jitter. Each panel has a flat title rule, the chart has time and RTT axes, and the stats line pins now, 2-second average, and peak. The middle strip shows observed health, the QUIC canary, and the Cloudflare edge. The bottom split shows path RTT ratio bars, the best resolver, and per-target rows with deltas against the 5-minute baseline. A one-line alert strip shows a running A/B test or the current findings.

The IPC reader runs on its own task and the UI polls it every 200 ms, so rendering never waits on network I/O.

## Configuration

| Variable | Purpose |
| --- | --- |
| `NETD_SOCKET` | IPC endpoint shared by all three programs |
| `NETPROBE_RESOLVERS` | Comma-separated extra DNS servers, `ip` or `ip:port` |
| `NETPROBE_TARGETS` | Comma-separated extra probes, `label=host:port` or `host:port` |
| `NETPROBE_ALLOW` | Only correlate processes whose name contains one of these |
| `NETPROBE_BLOCK` | Extra process names to exclude from correlation |
| `NETPROBE_SOCKET_LIMIT` | Maximum correlated probe targets, default 8 |

## What it measures

Each tick probes the gateway, `1.1.1.1:443`, `1.0.0.1:443`, up to four DNS resolvers, the HTTP/3 canary when enabled, up to three socket-correlated application endpoints, and any configured targets. Probes run concurrently with bounded timeouts.

Every target keeps a 64-sample window with p50, p95, p99, RFC 3550 jitter, median absolute deviation of consecutive deltas, loss, sample count, and last seen RTT. A 300-point window supplies the 5-minute baseline and delta flags. Targets are ranked by the advisory score, which compares loss first, then jitter, then p95.

Resolver racing measures UDP answer time and answer consistency against the first reference answer. It ranks resolvers by consistency, then speed, and publishes a recommendation only. It never edits system DNS settings.

Interface posture reports Wi-Fi or Ethernet, MTU, link speed, RSSI and channel when the OS exposes them, ECN, and the qdisc. The MTU canary runs a bounded binary search with DF-bit pings. Egress IP, ASN, and colo changes are recorded as drift events.

Read-only socket correlation maps remote endpoints to process names for extra probe targets. It uses `lsof` on macOS, `/proc/net` on Linux, and `netstat` plus `tasklist` on Windows. It never captures packets or reads payloads.

The classifier emits these findings from pure rules: `gateway_spike`, `wifi_contention`, `dns_slow_or_unstable`, `mtu_blackhole`, `isp_peering_degradation`, `route_or_nat_drift`, and `bufferbloat_suspect`. Each carries a severity, confidence, evidence, and remediation.

## Zero-trust guarantees

There is no TUN or TAP device, no SOCKS or HTTP proxy, no WireGuard relay, no TLS interception, no kernel driver, and no process memory or DLL injection. Socket tables are read-only. DNS and routing changes are advisory only. The daemon never steers or proxies traffic.

## Privilege and platform limits

ICMP goes through the system `ping` command. Raw sockets are never opened. If `ping` is missing or blocked, ICMP probes and MTU discovery stay unavailable, and TCP and DNS still work.

DNS racing uses plain UDP to port 53. DoH and DoT transports are not implemented. A resolver can only be ranked if it answers UDP.

Wi-Fi RSSI and channel need `airport` or a privileged `wdutil` on macOS, and are often unavailable. Linux reads `/proc/net/wireless` and `iw`. Windows reads `netsh wlan`. Qdisc and CAKE posture are Linux-only through `tc`. ECN detection is best effort on every platform.

Socket correlation degrades to a status message when the OS command is missing or restricted. Correlated application probes use TCP reachability RTT to the remote endpoint, not the application's own protocol RTT.

Historical A/B results are appended to a bounded NDJSON rollup next to the socket. SQLite is not used.

The Windows path type-checks with

```sh
rustup target add x86_64-pc-windows-gnu
cargo check --workspace --target x86_64-pc-windows-gnu
```

but it has not been run on Windows in this repository.

## IPC protocol

The daemon writes a 4-byte big-endian length, then a JSON object. The current snapshot has these top-level fields:

```json
{"schema_version":2,"p50_us":12000,"p95_us":48000,"jitter_us":3500,"loss_pct":0.5,"colo":"SJC","asn":"13335","uptime_s":42,"seq":7,"canary_enabled":true,"h3_rtt_ms":21,"probes":[],"targets":[],"resolvers":[],"findings":[],"interface":{},"mtu":null,"drift":[],"bufferbloat":null,"ab":null,"export":{"path":"","state":"Idle","message":""}}
```

The reader rejects a frame larger than 1 MiB before allocating its buffer. Missing fields in older frames fall back to defaults. On Unix, the daemon sets the socket mode to `0600` after binding. It removes the socket when it exits.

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
| `crates/worker` | Probes, resolver racing, interface posture, socket correlation, CF trace |
| `crates/netd` | Daemon state, IPC, A/B runner, rollup, export |
| `crates/cli` | `netd-cli` commands and reports |
| `crates/tui` | `netd-tui` dashboard |

## Test

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

## Build notes

`.cargo/config.toml` contains the linker settings from the original plan for x86_64 Linux and macOS. The target `rustflags` also pass `--cfg reqwest_unstable`, which reqwest requires for its HTTP/3 feature. `sccache` is not installed on this machine, so the `rustc-wrapper` line is commented out.

## License

MIT. See [LICENSE](LICENSE).
