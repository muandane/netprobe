//! Network probes. Everything here is bounded and non-intrusive.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout, Instant};

pub const PRIMARY_TARGET: &str = "1.1.1.1:443";
pub const ALT_TARGET: &str = "1.0.0.1:443";
pub const DNS_NAME: &str = "one.one.one.one";

/// RTT of a TCP connect. A refused connection still proves the host answered.
pub async fn tcp_rtt_us(target: &str, limit: Duration) -> Option<u32> {
    let started = Instant::now();
    match timeout(limit, TcpStream::connect(target)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            Some(elapsed_us(started.elapsed()))
        }
        Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
            Some(elapsed_us(started.elapsed()))
        }
        _ => None,
    }
}

/// Default gateway, when the platform command exposes it.
pub fn default_gateway() -> Option<IpAddr> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.trim() == "gateway" {
                value.trim().parse().ok()
            } else {
                None
            }
        })
    }
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        text.split_whitespace()
            .skip_while(|word| *word != "via")
            .nth(1)
            .and_then(|value| value.parse().ok())
    }
    #[cfg(windows)]
    {
        let output = Command::new("ipconfig").output().ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        text.lines().find_map(|line| {
            if !line.to_ascii_lowercase().contains("default gateway") {
                return None;
            }
            let (_, value) = line.split_once(':')?;
            value.trim().parse().ok()
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        None
    }
}

/// ICMP RTT through the system `ping` command. Raw sockets are never opened
/// in this process.
pub async fn ping_rtt_us(host: IpAddr, limit: Duration) -> Option<u32> {
    let mut command = tokio::process::Command::new("ping");
    command
        .arg("-n")
        .arg("-c")
        .arg("1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "macos")]
    command.arg("-W").arg(limit.as_millis().to_string());
    #[cfg(target_os = "linux")]
    command.arg("-W").arg(limit.as_secs().max(1).to_string());
    #[cfg(windows)]
    command.arg("-w").arg(limit.as_millis().to_string());
    command.arg(host.to_string());
    command.kill_on_drop(true);

    let child = command.spawn().ok()?;
    let output = timeout(limit + Duration::from_millis(250), child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_ping_time(&String::from_utf8_lossy(&output.stdout))
}

pub fn parse_ping_time(output: &str) -> Option<u32> {
    if let Some(index) = output.find("time<") {
        let rest = &output[index + 5..];
        let number: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        return Some((number.parse::<f64>().ok()? / 2.0 * 1000.0) as u32);
    }

    let index = output.find("time=")?;
    let rest = &output[index + 5..];
    let number: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let ms: f64 = number.parse().ok()?;
    Some((ms * 1000.0).round() as u32)
}

/// One UDP DNS exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    pub answers: Vec<IpAddr>,
    pub elapsed_us: u32,
}

pub async fn dns_query(server: SocketAddr, name: &str, limit: Duration) -> io::Result<DnsAnswer> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(server).await?;

    let id = next_query_id();
    let query = build_query(id, name);
    let started = Instant::now();
    socket.send(&query).await?;

    let mut buffer = [0u8; 512];
    let len = timeout(limit, socket.recv(&mut buffer))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns query timed out"))??;
    let elapsed = elapsed_us(started.elapsed());
    let answers = parse_response(&buffer[..len], id)?;

    Ok(DnsAnswer {
        answers,
        elapsed_us: elapsed,
    })
}

fn next_query_id() -> u16 {
    static COUNTER: AtomicU16 = AtomicU16::new(1);
    COUNTER.fetch_add(0x9e37, Ordering::Relaxed)
}

fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut query = Vec::with_capacity(32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&[0; 6]);

    for label in name.trim_end_matches('.').split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query
}

fn parse_response(packet: &[u8], id: u16) -> io::Result<Vec<IpAddr>> {
    if packet.len() < 12 {
        return Err(invalid("dns response shorter than a header"));
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != id {
        return Err(invalid("dns response id mismatch"));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(invalid("dns packet is not a response"));
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(invalid(format!("dns rcode {rcode}")));
    }

    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    let mut position = 12;

    for _ in 0..questions {
        position = skip_name(packet, position)?;
        position = position
            .checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| invalid("truncated dns question"))?;
    }

    let mut addresses = Vec::new();
    for _ in 0..answers {
        position = skip_name(packet, position)?;
        if position + 10 > packet.len() {
            return Err(invalid("truncated dns answer"));
        }
        let record_type = u16::from_be_bytes([packet[position], packet[position + 1]]);
        let length = u16::from_be_bytes([packet[position + 8], packet[position + 9]]) as usize;
        position += 10;
        let end = position
            .checked_add(length)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| invalid("truncated dns rdata"))?;

        match (record_type, length) {
            (1, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(
                packet[position],
                packet[position + 1],
                packet[position + 2],
                packet[position + 3],
            ))),
            (28, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[position..end]);
                addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        position = end;
    }

    Ok(addresses)
}

fn skip_name(packet: &[u8], mut position: usize) -> io::Result<usize> {
    loop {
        let length = *packet
            .get(position)
            .ok_or_else(|| invalid("truncated dns name"))?;
        if length == 0 {
            return Ok(position + 1);
        }
        if length & 0xc0 == 0xc0 {
            return position
                .checked_add(2)
                .filter(|end| *end <= packet.len())
                .ok_or_else(|| invalid("truncated dns pointer"));
        }
        position += 1 + length as usize;
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Overlap of two answer sets as a percentage. Identical empty sets are 100%.
pub fn consistency_pct(reference: &[IpAddr], sample: &[IpAddr]) -> f32 {
    let reference: HashSet<IpAddr> = reference.iter().copied().collect();
    let sample: HashSet<IpAddr> = sample.iter().copied().collect();
    let union = reference.union(&sample).count();
    if union == 0 {
        return 100.0;
    }
    reference.intersection(&sample).count() as f32 / union as f32 * 100.0
}

/// Resolver candidates in preference order: system, configured, public.
pub fn resolver_candidates() -> Vec<SocketAddr> {
    resolver_candidates_with(&[])
}

/// Like [`resolver_candidates`], with extra resolvers slotted after the
/// system ones and before the `NETPROBE_RESOLVERS` environment list.
/// Duplicates keep their first occurrence.
pub fn resolver_candidates_with(extra: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut all = system_resolvers();
    all.extend(extra.iter().copied());
    all.extend(configured_resolvers());
    all.extend(public_resolvers());

    let mut seen = HashSet::new();
    all.retain(|address| seen.insert(*address));
    all
}

fn public_resolvers() -> Vec<SocketAddr> {
    ["1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "9.9.9.9:53"]
        .iter()
        .filter_map(|address| address.parse().ok())
        .collect()
}

fn configured_resolvers() -> Vec<SocketAddr> {
    let Some(value) = std::env::var_os("NETPROBE_RESOLVERS") else {
        return Vec::new();
    };
    value
        .to_string_lossy()
        .split(',')
        .filter_map(|address| {
            let address = address.trim();
            address.parse().ok().or_else(|| {
                address
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            })
        })
        .collect()
}

fn system_resolvers() -> Vec<SocketAddr> {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/etc/resolv.conf")
            .map(|text| parse_resolv_conf(&text))
            .unwrap_or_default()
    }
    #[cfg(windows)]
    {
        let output = Command::new("ipconfig").arg("/all").output().ok();
        output
            .map(|output| parse_ipconfig_dns(&String::from_utf8_lossy(&output.stdout)))
            .unwrap_or_default()
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

pub fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            let ip: IpAddr = words.next()?.parse().ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

pub fn parse_ipconfig_dns(text: &str) -> Vec<SocketAddr> {
    let mut addresses = Vec::new();
    let mut collecting = false;

    for line in text.lines() {
        let trimmed = line.trim();
        let indented = line.starts_with(char::is_whitespace);

        if trimmed.to_ascii_lowercase().starts_with("dns servers") {
            collecting = true;
            if let Some((_, value)) = trimmed.split_once(':') {
                if let Ok(ip) = value.trim().parse::<IpAddr>() {
                    addresses.push(SocketAddr::new(ip, 53));
                }
            }
            continue;
        }

        if collecting && indented {
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                addresses.push(SocketAddr::new(ip, 53));
                continue;
            }
        }

        collecting = false;
    }

    addresses
}

/// Bounded DF-bit MTU discovery result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MtuProbe {
    pub largest_ok_mtu: Option<u16>,
    pub df_failed_at: Option<u16>,
}

/// Binary search between a known floor and ceiling. `works` must be
/// monotonic: every MTU at or below the real path MTU succeeds.
pub async fn pmtu_search<F, Fut>(floor: u16, ceiling: u16, works: F) -> MtuProbe
where
    F: Fn(u16) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    if works(ceiling).await {
        return MtuProbe {
            largest_ok_mtu: Some(ceiling),
            df_failed_at: None,
        };
    }
    if !works(floor).await {
        return MtuProbe {
            largest_ok_mtu: None,
            df_failed_at: Some(floor),
        };
    }

    let mut ok = floor;
    let mut failed = ceiling;
    while failed - ok > 1 {
        let middle = ok + (failed - ok) / 2;
        if works(middle).await {
            ok = middle;
        } else {
            failed = middle;
        }
    }

    MtuProbe {
        largest_ok_mtu: Some(ok),
        df_failed_at: Some(failed),
    }
}

/// Probe the path MTU with DF-bit ICMP through the system `ping`.
pub async fn pmtu_probe(host: IpAddr, limit: Duration) -> MtuProbe {
    pmtu_search(1_200, 1_500, |mtu| async move {
        df_ping(host, mtu, limit).await
    })
    .await
}

async fn df_ping(host: IpAddr, mtu: u16, limit: Duration) -> bool {
    let payload = mtu.saturating_sub(28);
    let mut command = tokio::process::Command::new("ping");
    command
        .arg("-n")
        .arg("-c")
        .arg("1")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "macos")]
    command.arg("-D");
    #[cfg(target_os = "linux")]
    command.arg("-M").arg("do");
    #[cfg(windows)]
    command.arg("-f");
    #[cfg(target_os = "macos")]
    command.arg("-W").arg(limit.as_millis().to_string());
    #[cfg(target_os = "linux")]
    command.arg("-W").arg(limit.as_secs().max(1).to_string());
    #[cfg(windows)]
    command.arg("-w").arg(limit.as_millis().to_string());
    command
        .arg("-s")
        .arg(payload.to_string())
        .arg(host.to_string());
    command.kill_on_drop(true);

    let Ok(child) = command.spawn() else {
        return false;
    };
    timeout(limit + Duration::from_millis(250), child.wait_with_output())
        .await
        .map(|result| result.is_ok_and(|output| output.status.success()))
        .unwrap_or(false)
}

fn elapsed_us(duration: Duration) -> u32 {
    duration.as_micros().min(u32::MAX as u128) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_refused_connection_counts_as_a_reply() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let rtt = runtime.block_on(tcp_rtt_us(&addr.to_string(), Duration::from_millis(500)));
        assert!(rtt.is_some());
    }

    #[test]
    fn ping_time_parses_common_outputs() {
        assert_eq!(parse_ping_time("64 bytes: time=12.3 ms"), Some(12_300));
        assert_eq!(parse_ping_time("time<1ms"), Some(500));
        assert_eq!(parse_ping_time("no timing here"), None);
    }

    #[test]
    fn dns_query_roundtrips_through_a_crafted_response() {
        let query = build_query(0x1234, DNS_NAME);
        let mut response = Vec::new();
        response.extend_from_slice(&query[..2]);
        response.extend_from_slice(&0x8180u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0; 4]);
        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[1, 2, 3, 4]);

        let answers = parse_response(&response, 0x1234).unwrap();
        assert_eq!(answers, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }

    #[test]
    fn dns_parser_rejects_wrong_id_rcode_and_truncation() {
        let query = build_query(7, "example.com");
        let mut response = Vec::new();
        response.extend_from_slice(&7u16.to_be_bytes());
        response.extend_from_slice(&0x8183u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&[0; 4]);
        response.extend_from_slice(&query[12..]);

        assert!(parse_response(&response, 7).is_err(), "rcode 3 must fail");
        assert!(parse_response(&response, 8).is_err(), "wrong id must fail");
        assert!(parse_response(&response[..8], 7).is_err(), "short header");
    }

    #[test]
    fn consistency_is_set_overlap() {
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "1.0.0.1".parse().unwrap();
        assert_eq!(consistency_pct(&[a, b], &[a, b]), 100.0);
        assert_eq!(consistency_pct(&[a], &[b]), 0.0);
        assert_eq!(consistency_pct(&[a, b], &[a]), 50.0);
        assert_eq!(consistency_pct(&[], &[]), 100.0);
    }

    #[test]
    fn resolv_conf_and_ipconfig_parse() {
        let resolv = "nameserver 192.168.1.1\nnameserver 1.1.1.1\nsearch lan\n";
        assert_eq!(
            parse_resolv_conf(resolv),
            vec![
                "192.168.1.1:53".parse().unwrap(),
                "1.1.1.1:53".parse().unwrap()
            ]
        );

        let ipconfig = "\
   DNS Servers . . . . . . . . . . . : 192.168.1.1
                                       8.8.8.8
   NetBIOS over Tcpip. . . . . . . . : Enabled
";
        assert_eq!(
            parse_ipconfig_dns(ipconfig),
            vec![
                "192.168.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap()
            ]
        );
    }

    #[test]
    fn resolver_candidates_with_keeps_extras_once_in_order() {
        let first: SocketAddr = "203.0.113.53:53".parse().unwrap();
        let second: SocketAddr = "203.0.113.54:53".parse().unwrap();
        let public: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let candidates = resolver_candidates_with(&[first, first, second, public]);

        assert_eq!(candidates.iter().filter(|addr| **addr == first).count(), 1);
        assert_eq!(candidates.iter().filter(|addr| **addr == public).count(), 1);
        let first_at = candidates.iter().position(|addr| *addr == first).unwrap();
        let second_at = candidates.iter().position(|addr| *addr == second).unwrap();
        assert!(first_at < second_at);
    }

    #[tokio::test]
    async fn pmtu_search_finds_the_largest_working_size() {
        let largest = 1_460;
        let result = pmtu_search(1_200, 1_500, |mtu| async move { mtu <= largest }).await;
        assert_eq!(result.largest_ok_mtu, Some(1_460));
        assert_eq!(result.df_failed_at, Some(1_461));
    }

    #[tokio::test]
    async fn pmtu_search_handles_full_and_zero_paths() {
        let full = pmtu_search(1_200, 1_500, |_| async { true }).await;
        assert_eq!(full.largest_ok_mtu, Some(1_500));
        assert_eq!(full.df_failed_at, None);

        let blocked = pmtu_search(1_200, 1_500, |_| async { false }).await;
        assert_eq!(blocked.largest_ok_mtu, None);
        assert_eq!(blocked.df_failed_at, Some(1_200));
    }
}
