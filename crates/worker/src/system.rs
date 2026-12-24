//! Best-effort interface metadata and byte counters.
//!
//! Commands here are read-only and run on demand. Fields that the OS does not
//! expose without privileges stay `None` and get a note.

use net_core::diagnose::Medium;
use std::process::Command;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InterfaceInfo {
    pub name: String,
    pub medium: Medium,
    pub mtu: Option<u16>,
    pub link_mbps: Option<u64>,
    pub rssi_dbm: Option<i16>,
    pub channel: Option<u16>,
    pub ecn: Option<bool>,
    pub qdisc: Option<String>,
    pub notes: Vec<String>,
}

/// Sample the default interface once. Cheap on Linux, a few read-only
/// commands on macOS and Windows.
pub fn interface_info() -> InterfaceInfo {
    let mut info = InterfaceInfo {
        name: default_interface_name().unwrap_or_default(),
        ..Default::default()
    };

    #[cfg(target_os = "macos")]
    macos_interface(&mut info);
    #[cfg(target_os = "linux")]
    linux_interface(&mut info);
    #[cfg(windows)]
    windows_interface(&mut info);

    if info.name.is_empty() {
        info.notes.push("default interface not found".to_string());
    }
    info
}

/// Transmitted and received bytes for the default interface.
pub fn interface_counters() -> Option<(u64, u64)> {
    #[cfg(target_os = "macos")]
    {
        let interface = default_interface_name()?;
        let output = Command::new("netstat").arg("-ib").output().ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        parse_netstat_ib(&text, &interface)
    }
    #[cfg(target_os = "linux")]
    {
        let interface = default_interface_name()?;
        let base = format!("/sys/class/net/{interface}/statistics");
        let tx = std::fs::read_to_string(format!("{base}/tx_bytes"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        let rx = std::fs::read_to_string(format!("{base}/rx_bytes"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        Some((tx, rx))
    }
    #[cfg(windows)]
    {
        let output = Command::new("netstat").arg("-e").output().ok()?;
        parse_netstat_e(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        None
    }
}

fn default_interface_name() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        parse_named_value(&text, "interface")
    }
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        text.split_whitespace()
            .skip_while(|word| *word != "dev")
            .nth(1)
            .map(str::to_string)
    }
    #[cfg(windows)]
    {
        let output = Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        parse_named_value(&text, "Name")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        None
    }
}

fn parse_named_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case(key) {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_string())
        } else {
            None
        }
    })
}

#[cfg(target_os = "macos")]
fn macos_interface(info: &mut InterfaceInfo) {
    if info.name.is_empty() {
        return;
    }

    if let Ok(output) = Command::new("ifconfig").arg(&info.name).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        let parsed = parse_ifconfig(&text);
        info.mtu = parsed.mtu;
        info.link_mbps = parsed.link_mbps;
        info.medium = if info.name.starts_with("en") {
            Medium::Ethernet
        } else {
            Medium::Unknown
        };
    }

    if let Ok(output) = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        if let Some(port) = hardware_port_for(&text, &info.name) {
            if port.to_ascii_lowercase().contains("wi-fi") {
                info.medium = Medium::Wifi;
            }
        }
    }

    if info.medium == Medium::Wifi {
        match Command::new("airport").arg("-I").output() {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout);
                info.rssi_dbm =
                    parse_named_value(&text, "agrCtlRSSI").and_then(|value| value.parse().ok());
                info.channel = parse_named_value(&text, "channel")
                    .and_then(|value| value.split_whitespace().next()?.parse().ok());
            }
            _ => {
                let (rssi, channel) = cached_wifi_summary();
                info.rssi_dbm = rssi;
                info.channel = channel;
                if rssi.is_none() && channel.is_none() {
                    info.notes.push(
                        "Wi-Fi RSSI and channel need airport, system_profiler, or privileged wdutil"
                            .to_string(),
                    );
                }
            }
        }
    }

    info.ecn = ["net.inet.tcp.ecn", "net.inet.tcp.ecn_enable"]
        .iter()
        .find_map(|key| {
            let output = Command::new("sysctl").args(["-n", key]).output().ok()?;
            if !output.status.success() {
                return None;
            }
            match String::from_utf8_lossy(&output.stdout).trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            }
        });
    info.notes
        .push("qdisc posture is a Linux concept".to_string());
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct IfconfigSummary {
    mtu: Option<u16>,
    link_mbps: Option<u64>,
}

#[cfg(target_os = "macos")]
fn parse_ifconfig(text: &str) -> IfconfigSummary {
    let mut summary = IfconfigSummary::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(index) = trimmed.find("mtu ") {
            summary.mtu = trimmed[index + 4..]
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        }
        if let Some(index) = trimmed.find("baseT") {
            let digits: String = trimmed[..index]
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            summary.link_mbps = digits.parse().ok();
        }
    }
    summary
}

#[cfg(target_os = "macos")]
fn hardware_port_for(text: &str, device: &str) -> Option<String> {
    let mut current = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
            current = Some(port.trim().to_string());
        } else if let Some(value) = trimmed.strip_prefix("Device:") {
            if value.trim() == device {
                return current;
            }
        }
    }
    None
}

/// `system_profiler` takes about two seconds, so cache its answer for five
/// minutes. Interface posture refreshes every few seconds and would otherwise
/// pay that cost each time.
#[cfg(target_os = "macos")]
type WifiSummary = (Option<i16>, Option<u16>);

#[cfg(target_os = "macos")]
type WifiCache = std::sync::Mutex<Option<(std::time::Instant, WifiSummary)>>;

#[cfg(target_os = "macos")]
fn cached_wifi_summary() -> WifiSummary {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const TTL: Duration = Duration::from_secs(300);
    static CACHE: OnceLock<WifiCache> = OnceLock::new();

    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((at, value)) = *guard {
            if at.elapsed() < TTL {
                return value;
            }
        }
    }
    let value = system_profiler_wifi();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), value));
    }
    value
}

#[cfg(target_os = "macos")]
fn system_profiler_wifi() -> WifiSummary {
    let Ok(output) = Command::new("system_profiler")
        .arg("SPAirPortDataType")
        .output()
    else {
        return (None, None);
    };
    if !output.status.success() {
        return (None, None);
    }
    parse_system_profiler_wifi(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(target_os = "macos")]
fn parse_system_profiler_wifi(text: &str) -> WifiSummary {
    let current = text
        .split_once("Current Network Information:")
        .map(|(_, rest)| rest)
        .unwrap_or(text);
    let current = current
        .split("Other Local Wi-Fi Networks:")
        .next()
        .unwrap_or(current);
    let mut rssi = None;
    let mut channel = None;
    for line in current.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Signal / Noise:") {
            rssi = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        } else if let Some(rest) = trimmed.strip_prefix("Channel:") {
            channel = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        }
        if rssi.is_some() && channel.is_some() {
            break;
        }
    }
    (rssi, channel)
}

#[cfg(target_os = "linux")]
fn linux_interface(info: &mut InterfaceInfo) {
    use std::path::Path;

    if info.name.is_empty() {
        return;
    }
    let base = format!("/sys/class/net/{}", info.name);
    let read = |name: &str| std::fs::read_to_string(format!("{base}/{name}")).ok();

    info.mtu = read("mtu").and_then(|value| value.trim().parse().ok());
    info.link_mbps = read("speed").and_then(|value| value.trim().parse().ok());
    info.medium = if Path::new(&format!("{base}/wireless")).exists() {
        Medium::Wifi
    } else {
        Medium::Ethernet
    };

    if let Ok(text) = std::fs::read_to_string("/proc/net/wireless") {
        info.rssi_dbm = parse_proc_wireless(&text, &info.name);
    }
    if info.medium == Medium::Wifi {
        if let Ok(output) = Command::new("iw")
            .args(["dev", &info.name, "info"])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            info.channel = parse_named_value(&text, "channel")
                .and_then(|value| value.split_whitespace().next()?.parse().ok());
        } else {
            info.notes.push("channel needs iw installed".to_string());
        }
    }

    info.ecn = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_ecn")
        .ok()
        .map(|value| value.trim() != "0");

    if let Ok(output) = Command::new("tc")
        .args(["qdisc", "show", "dev", &info.name])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        info.qdisc = text
            .split_whitespace()
            .skip_while(|word| *word != "qdisc")
            .nth(1)
            .map(str::to_string);
    } else {
        info.notes.push("qdisc needs tc installed".to_string());
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_wireless(text: &str, interface: &str) -> Option<i16> {
    text.lines()
        .filter(|line| !line.trim_start().starts_with('|'))
        .find(|line| line.trim_start().starts_with(&format!("{interface}:")))
        .and_then(|line| {
            let value = line.split(':').nth(1)?.split_whitespace().nth(2)?;
            value.trim_end_matches('.').parse().ok()
        })
}

#[cfg(windows)]
fn windows_interface(info: &mut InterfaceInfo) {
    if let Ok(output) = Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let parsed = parse_netsh_wlan(&text);
        if parsed.signal_pct.is_some() || parsed.channel.is_some() {
            info.medium = Medium::Wifi;
        }
        info.rssi_dbm = parsed.signal_pct.map(|percent| (percent as i16 / 2) - 100);
        info.channel = parsed.channel;
        info.link_mbps = parsed.rx_mbps;
    }

    if let Ok(output) = Command::new("netsh")
        .args(["int", "tcp", "show", "global"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        info.ecn = text
            .lines()
            .find(|line| line.to_ascii_lowercase().contains("ecn capability"))
            .map(|line| line.to_ascii_lowercase().contains("enabled"));
    }

    info.notes
        .push("MTU and qdisc posture are not queried on Windows".to_string());
}

#[cfg(windows)]
#[derive(Default)]
struct NetshWlan {
    signal_pct: Option<u8>,
    channel: Option<u16>,
    rx_mbps: Option<u64>,
}

#[cfg(windows)]
fn parse_netsh_wlan(text: &str) -> NetshWlan {
    let mut parsed = NetshWlan::default();
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "signal" {
            parsed.signal_pct = value.trim_end_matches('%').parse().ok();
        } else if name == "channel" {
            parsed.channel = value.parse().ok();
        } else if name.starts_with("receive rate") {
            parsed.rx_mbps = value
                .split_whitespace()
                .next()
                .and_then(|number| number.parse::<f64>().ok())
                .map(|rate| rate as u64);
        }
    }
    parsed
}

#[cfg(any(target_os = "macos", test))]
fn parse_netstat_ib(text: &str, interface: &str) -> Option<(u64, u64)> {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || fields[0] != interface || !fields[2].starts_with("<Link#") {
            continue;
        }
        let rx: u64 = fields[6].parse().ok()?;
        let tx: u64 = fields[9].parse().ok()?;
        return Some((tx, rx));
    }
    None
}

#[cfg(any(windows, test))]
fn parse_netstat_e(text: &str) -> Option<(u64, u64)> {
    let mut received = None;
    let mut sent = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() == Some(&"Bytes") && fields.len() >= 3 {
            received = fields[1].parse().ok();
            sent = fields[2].parse().ok();
        }
    }
    Some((sent?, received?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn ifconfig_media_and_mtu_parse() {
        let text = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=6460<TSO4,TSO6>
	media: autoselect (1000baseT <full-duplex>)
	status: active
";
        let summary = parse_ifconfig(text);
        assert_eq!(summary.mtu, Some(1500));
        assert_eq!(summary.link_mbps, Some(1000));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn hardware_port_lookup_matches_the_device() {
        let text = "\
Hardware Port: Wi-Fi
Device: en0

Hardware Port: Ethernet
Device: en5
";
        assert_eq!(hardware_port_for(text, "en0").as_deref(), Some("Wi-Fi"));
        assert_eq!(hardware_port_for(text, "en5").as_deref(), Some("Ethernet"));
        assert_eq!(hardware_port_for(text, "en9"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn system_profiler_wifi_parses_only_the_current_network() {
        let text = "\
Wi-Fi:

      Interfaces:
        en0:

          Current Network Information:
            MyNetwork:
              PHY Mode: 802.11ax
              Channel: 40 (5GHz, 80MHz)
              Signal / Noise: -72 dBm / -90 dBm
              Transmit Rate: 324

          Other Local Wi-Fi Networks:
            Neighbor:
              Channel: 149 (5GHz, 160MHz)
              Signal / Noise: -50 dBm / -92 dBm
";
        assert_eq!(parse_system_profiler_wifi(text), (Some(-72), Some(40)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_wireless_reads_the_signal_column() {
        let text = "\
Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
 wlan0: 0000   54.  -56.  -256        0      0      0      5      0        0
";
        assert_eq!(parse_proc_wireless(text, "wlan0"), Some(-56));
        assert_eq!(parse_proc_wireless(text, "wlan1"), None);
    }

    #[cfg(windows)]
    #[test]
    fn netsh_wlan_parses_signal_channel_and_rate() {
        let text = "\
    Name                   : Wi-Fi
    Signal                 : 80%
    Channel                : 36
    Receive rate (Mbps)    : 866.7
";
        let parsed = parse_netsh_wlan(text);
        assert_eq!(parsed.signal_pct, Some(80));
        assert_eq!(parsed.channel, Some(36));
        assert_eq!(parsed.rx_mbps, Some(866));
    }

    #[test]
    fn netstat_link_row_gives_tx_and_rx() {
        let text = "\
Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
en0        1500  <Link#4>    aa:bb:cc:dd:ee:ff  1000     0    5000000     2000     0   10000000     0
en0        1500  192.168.1.0     192.168.1.2   900     0    4000000     1900     0    9000000     0
";
        assert_eq!(parse_netstat_ib(text, "en0"), Some((10_000_000, 5_000_000)));
    }

    #[test]
    fn netstat_e_gives_totals() {
        let text = "\
Interface Statistics

                           Received            Sent

Bytes                   1234567          7654321
Unicast packets            1000             2000
";
        assert_eq!(parse_netstat_e(text), Some((7_654_321, 1_234_567)));
    }
}
