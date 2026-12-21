# netprobe

A local network probe with a daemon, CLI, and terminal dashboard. The daemon samples latency to `1.1.1.1`, the default gateway, and DNS, keeps rolling windows of the results, and publishes snapshots over local IPC. Clients read the snapshots. No server or account is needed.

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

Then read it from another terminal.

```sh
netd-cli
netd-cli --watch
netd-tui
```

Inside the workspace, the same commands are `cargo run -p netd`, `cargo run -p netd-cli`, and `cargo run -p netd-tui`.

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
netd-cli --socket /tmp/netprobe.sock --json
```

## Test

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

## TUI

Run `netd-tui`, optionally with `--socket PATH`. The dashboard opens on the Graph tab. Tabs are `1` Overview, `2` Activity, `3` Graph, and `4` Health.

| Key | Action |
| --- | --- |
| `1`-`4` | Switch tab |
| `r` | Force a probe now |
| `c` | Toggle the canary probe and its graph series |
| `e` | Export the snapshot and 5-minute baseline as JSON |
| `h` | Toggle help |
| `q` | Quit |

The Graph tab mirrors the RTT series above a zero baseline and the selected lower series below it. The lower series is the QUIC canary delta when it has data, otherwise loss, otherwise jitter. Each panel has a flat title rule, the chart has time and RTT axes, and the stats line pins now, 2-second average, and peak. The middle strip shows observed health, the QUIC canary, and the Cloudflare edge. The bottom split shows path RTT ratio bars and per-probe statistics with deltas against the 5-minute baseline.

The IPC reader runs on its own task and the UI polls it every 200 ms, so rendering never waits on network I/O. History holds 300 snapshots, about five minutes at the daemon's one-second cadence.

## HTTP/3 canary

The default build has no HTTP client and reports `colo` as `?`. To enable the Cloudflare trace over HTTP/3:

```sh
cargo run -p netd --features h3-canary
```

This pulls in `reqwest` with its `http3` feature and uses `http3_prior_knowledge()`. The canary speaks QUIC directly and does not fall back to TCP. The parser also reads `asn`, `warp`, and the request time. The snapshot publishes `colo`, `ASN`, and the request time, and the TUI shows them.

## Probe behavior

On each tick, `netd` tries these probes in order:

1. TCP connect to `1.1.1.1:443`
2. TCP connect to the default gateway, if one was discovered
3. A DNS lookup for `one.one.one.one`

A probe is attempted only when the ones before it did not reply. A refused TCP connection counts as a reply because the host answered. Any other failure, including a timeout or unreachable error, counts as a lost sample. Failed ticks back off exponentially with deterministic per-attempt jitter, capped at 8 seconds.

Each target keeps its own 64-sample window for last, p50, p95, and loss figures. The DNS fallback uses the OS resolver, so a cached answer can report near-zero RTT. Gateway discovery runs on macOS and Linux. Other systems skip that probe.

The aggregate snapshot window holds 64 samples. The percentile index is `(len - 1) * pct / 100`. `jitter_us` is the largest absolute difference between consecutive RTT samples in arrival order.

## IPC protocol

The daemon writes a 4-byte big-endian length, then a JSON object:

```json
{"p50_us":12000,"p95_us":48000,"jitter_us":3500,"loss_pct":0.5,"colo":"SJC","asn":"13335","uptime_s":42,"seq":7,"canary_enabled":true,"h3_rtt_ms":21,"probes":[{"kind":"primary","target":"1.1.1.1:443","proto":"TCP","attempts":9,"last_us":11000,"p50_us":11500,"p95_us":20000,"loss_pct":11.1}]}
```

The reader rejects a frame larger than 1 MiB before allocating its buffer. Missing fields in older frames fall back to defaults. On Unix, the daemon sets the socket mode to `0600` after binding. It removes the socket when it exits.

A client may send the same framing back with a command:

```json
{"cmd":"probe"}
{"cmd":"canary","enabled":false}
{"cmd":"shutdown"}
```

## Platform support

Unix uses a Unix domain socket. Windows uses a named pipe. The endpoint path maps to `\\.\pipe\<file stem>`, so the default `netd.sock` becomes `\\.\pipe\netd`. A value that already starts with `\\.\pipe\` is used unchanged.

The Windows code type-checks with:

```sh
rustup target add x86_64-pc-windows-gnu
cargo check --workspace --target x86_64-pc-windows-gnu
```

It has not been run on Windows in this repository.

## Layout

| Crate | Purpose |
| --- | --- |
| `crates/net-core` | Fixed-capacity ring buffer, percentiles, loss, backoff |
| `crates/worker` | Cloudflare `/cdn-cgi/trace` parsing, opt-in HTTP/3 canary |
| `crates/netd` | Probe loop, snapshot daemon, length-prefixed JSON IPC |
| `crates/cli` | `netd-cli`, the one-shot and `--watch` client |
| `crates/tui` | `netd-tui`, the `ratatui` dashboard |

## Build notes

`.cargo/config.toml` contains the linker settings from the original plan for x86_64 Linux and macOS. The target `rustflags` also pass `--cfg reqwest_unstable`, which reqwest requires for its HTTP/3 feature. `sccache` is not installed on this machine, so the `rustc-wrapper` line is commented out. Install `sccache` and uncomment the line to enable caching.

If `cargo-watch` is not installed, run the check and test directly:

```sh
cargo check -p net-core && cargo test -p net-core
```

## License

MIT. See [LICENSE](LICENSE).
