use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

pub const PRIMARY_TARGET: &str = "1.1.1.1:443";
const GATEWAY_PORT: u16 = 443;
const DNS_TARGET: &str = "one.one.one.one:443";

/// One member of the probe set. The enum index keys fixed-size arrays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    Primary = 0,
    Gateway = 1,
    Dns = 2,
}

impl ProbeKind {
    pub const COUNT: usize = 3;
    pub const ALL: [ProbeKind; Self::COUNT] = [Self::Primary, Self::Gateway, Self::Dns];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn proto(self) -> &'static str {
        match self {
            Self::Primary | Self::Gateway => "TCP",
            Self::Dns => "DNS",
        }
    }

    /// Stable wire label. Display code keys on this, not on the target text.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Gateway => "gateway",
            Self::Dns => "dns",
        }
    }

    pub fn target(self, gateway: Option<IpAddr>) -> String {
        match self {
            Self::Primary => PRIMARY_TARGET.to_string(),
            Self::Gateway => gateway
                .map(|addr| SocketAddr::new(addr, GATEWAY_PORT).to_string())
                .unwrap_or_else(|| "gateway".to_string()),
            Self::Dns => DNS_TARGET.to_string(),
        }
    }
}

/// Results of one tick, in attempt order. A probe that was not attempted is
/// absent rather than recorded as a loss.
#[derive(Clone, Debug, Default)]
pub struct ProbeRound {
    pub results: Vec<(ProbeKind, Option<u32>)>,
}

impl ProbeRound {
    /// First successful reply in attempt order, which is the aggregate RTT.
    pub fn first_reply(&self) -> Option<u32> {
        self.results.iter().find_map(|(_, rtt)| *rtt)
    }
}

/// Try the primary target, then the gateway and DNS only if the primary
/// failed. Stops as soon as one probe replies.
pub async fn probe_round(gateway: Option<IpAddr>, limit: Duration) -> ProbeRound {
    let mut results = Vec::with_capacity(ProbeKind::COUNT);

    results.push((ProbeKind::Primary, tcp_rtt_us(PRIMARY_TARGET, limit).await));

    if results[0].1.is_none() {
        if let Some(gateway) = gateway {
            let target = ProbeKind::Gateway.target(Some(gateway));
            results.push((ProbeKind::Gateway, tcp_rtt_us(&target, limit).await));
        }
        if results.iter().all(|(_, rtt)| rtt.is_none()) {
            results.push((ProbeKind::Dns, dns_rtt_us(limit).await));
        }
    }

    ProbeRound { results }
}

/// Measure a TCP connect. A refused connection still proves the host answered,
/// so it counts as a successful RTT rather than packet loss.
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

async fn dns_rtt_us(limit: Duration) -> Option<u32> {
    let started = Instant::now();
    match timeout(limit, tokio::net::lookup_host(DNS_TARGET)).await {
        Ok(Ok(mut addrs)) => {
            addrs.next()?;
            Some(elapsed_us(started.elapsed()))
        }
        _ => None,
    }
}

fn elapsed_us(duration: Duration) -> u32 {
    duration.as_micros().min(u32::MAX as u128) as u32
}

/// Discover the default gateway once at startup.
#[cfg(target_os = "macos")]
pub fn default_gateway() -> Option<IpAddr> {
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
pub fn default_gateway() -> Option<IpAddr> {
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

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn default_gateway() -> Option<IpAddr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refused_connection_counts_as_a_reply() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let rtt = tcp_rtt_us(&addr.to_string(), Duration::from_millis(500)).await;
        assert!(rtt.is_some());
    }

    #[test]
    fn first_reply_follows_attempt_order() {
        let round = ProbeRound {
            results: vec![
                (ProbeKind::Primary, None),
                (ProbeKind::Gateway, Some(5)),
                (ProbeKind::Dns, Some(7)),
            ],
        };
        assert_eq!(round.first_reply(), Some(5));

        let lost = ProbeRound {
            results: vec![(ProbeKind::Primary, None), (ProbeKind::Dns, None)],
        };
        assert_eq!(lost.first_reply(), None);
    }

    #[test]
    fn elapsed_saturates_at_u32_max() {
        assert_eq!(elapsed_us(Duration::from_micros(1)), 1);
        assert_eq!(elapsed_us(Duration::from_secs(10_000)), u32::MAX);
    }
}
