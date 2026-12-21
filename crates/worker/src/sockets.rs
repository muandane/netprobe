//! Read-only active-socket correlation.
//!
//! The socket table maps remote endpoints to processes so the daemon can pick
//! extra probe targets. No packets are captured and no payload is inspected.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::process::Command;

const DEFAULT_BLOCK: &[&str] = &["mDNSResponder", "rapportd", "identityservicesd"];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub pid: Option<u32>,
    pub process: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketTable {
    pub flows: Vec<Flow>,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketFilter {
    pub allow: Vec<String>,
    pub block: Vec<String>,
    pub limit: usize,
}

impl Default for SocketFilter {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            block: DEFAULT_BLOCK.iter().map(|name| name.to_string()).collect(),
            limit: 8,
        }
    }
}

impl SocketFilter {
    pub fn from_env() -> Self {
        let mut filter = Self {
            allow: env_list("NETPROBE_ALLOW"),
            ..Self::default()
        };
        filter.block.extend(env_list("NETPROBE_BLOCK"));
        if let Some(limit) = std::env::var("NETPROBE_SOCKET_LIMIT")
            .ok()
            .and_then(|value| value.parse().ok())
        {
            filter.limit = limit;
        }
        filter
    }

    pub fn accepts(&self, flow: &Flow) -> bool {
        if flow.remote_ip.is_loopback()
            || flow.remote_ip.is_unspecified()
            || flow.remote_ip.is_multicast()
            || matches!(flow.remote_port, 53 | 5353)
        {
            return false;
        }

        let process = flow.process.to_ascii_lowercase();
        if self
            .block
            .iter()
            .any(|name| process.contains(&name.to_ascii_lowercase()))
        {
            return false;
        }

        self.allow.is_empty()
            || self
                .allow
                .iter()
                .any(|name| process.contains(&name.to_ascii_lowercase()))
    }
}

fn env_list(name: &str) -> Vec<String> {
    std::env::var(name)
        .map(|value| {
            value
                .split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Query the platform socket table and apply the candidate filter.
pub fn socket_table(filter: &SocketFilter) -> SocketTable {
    #[cfg(target_os = "macos")]
    {
        lsof_table(filter)
    }
    #[cfg(target_os = "linux")]
    {
        proc_table(filter)
    }
    #[cfg(windows)]
    {
        netstat_table(filter)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        SocketTable {
            flows: Vec::new(),
            status: "socket table unavailable on this platform".to_string(),
        }
    }
}

fn finish(mut flows: Vec<Flow>, filter: &SocketFilter) -> SocketTable {
    let mut seen = HashSet::new();
    flows.retain(|flow| {
        filter.accepts(flow)
            && seen.insert((flow.remote_ip, flow.remote_port, flow.process.clone()))
    });
    flows.sort_by(|a, b| {
        a.process
            .cmp(&b.process)
            .then(a.remote_ip.cmp(&b.remote_ip))
            .then(a.remote_port.cmp(&b.remote_port))
    });
    flows.truncate(filter.limit);

    SocketTable {
        status: if flows.is_empty() {
            "no candidate flows".to_string()
        } else {
            format!("{} candidate flows", flows.len())
        },
        flows,
    }
}

#[cfg(target_os = "macos")]
fn lsof_table(filter: &SocketFilter) -> SocketTable {
    let output = Command::new("lsof")
        .args(["-nP", "-iTCP", "-iUDP", "-FpcnP"])
        .output();

    match output {
        Ok(output) if output.status.success() || !output.stdout.is_empty() => {
            finish(parse_lsof(&String::from_utf8_lossy(&output.stdout)), filter)
        }
        Ok(output) => SocketTable {
            flows: Vec::new(),
            status: format!("lsof failed: {}", output.status),
        },
        Err(err) => SocketTable {
            flows: Vec::new(),
            status: format!("lsof unavailable: {err}"),
        },
    }
}

/// Parse `lsof -FpcnP` field output. Each `n` field is a socket endpoint, and
/// a `->` marks the remote side of a connected flow.
pub fn parse_lsof(text: &str) -> Vec<Flow> {
    let mut pid = None;
    let mut process = String::new();
    let mut protocol = String::new();
    let mut flows = Vec::new();

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_at(1);
        match key {
            "p" => pid = value.parse().ok(),
            "c" => process = value.to_string(),
            "P" => protocol = value.to_ascii_lowercase(),
            "n" => {
                let Some(remote) = value.split_once("->").map(|(_, remote)| remote) else {
                    continue;
                };
                let Some((remote_ip, remote_port)) = parse_endpoint(remote) else {
                    continue;
                };
                flows.push(Flow {
                    remote_ip,
                    remote_port,
                    pid,
                    process: process.clone(),
                    protocol: protocol.clone(),
                });
            }
            _ => {}
        }
    }

    flows
}

#[cfg(target_os = "linux")]
fn proc_table(filter: &SocketFilter) -> SocketTable {
    let users = inode_users();
    let mut flows = Vec::new();

    for (path, protocol) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp6"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp6"),
    ] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for entry in parse_proc_net(&text) {
            if entry.remote.1 == 0 {
                continue;
            }
            let (pid, process) = users
                .get(&entry.inode)
                .map(|(pid, process)| (Some(*pid), process.clone()))
                .unwrap_or((None, "unknown".to_string()));
            flows.push(Flow {
                remote_ip: entry.remote.0,
                remote_port: entry.remote.1,
                pid,
                process,
                protocol: protocol.to_string(),
            });
        }
    }

    let mut table = finish(flows, filter);
    if table.status == "no candidate flows" {
        table.status = "no candidate flows (read /proc/net/*)".to_string();
    }
    table
}

#[cfg(target_os = "linux")]
fn inode_users() -> HashMap<u32, (u32, String)> {
    let mut users = HashMap::new();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return users;
    };

    for entry in processes.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let process = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|name| name.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(link) = link.to_str() else {
                continue;
            };
            let Some(inode) = link
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|inode| inode.parse().ok())
            else {
                continue;
            };
            users.insert(inode, (pid, process.clone()));
        }
    }

    users
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcEntry {
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub inode: u32,
}

pub fn parse_proc_net(text: &str) -> Vec<ProcEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                return None;
            }
            Some(ProcEntry {
                local: parse_proc_endpoint(fields[1])?,
                remote: parse_proc_endpoint(fields[2])?,
                inode: fields[9].parse().ok()?,
            })
        })
        .collect()
}

/// `/proc/net/*` prints each 32-bit word in host byte order.
pub fn parse_proc_endpoint(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;

    match address.len() {
        8 => {
            let word = u32::from_str_radix(address, 16).ok()?;
            let [a, b, c, d] = word.to_ne_bytes();
            Some((IpAddr::from([a, b, c, d]), port))
        }
        32 => {
            let mut octets = [0u8; 16];
            for (index, chunk) in address.as_bytes().chunks(8).enumerate() {
                let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                octets[index * 4..index * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            Some((IpAddr::from(octets), port))
        }
        _ => None,
    }
}

#[cfg(windows)]
fn netstat_table(filter: &SocketFilter) -> SocketTable {
    let names = Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()
        .map(|output| parse_tasklist(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or_default();

    match Command::new("netstat").arg("-ano").output() {
        Ok(output) => finish(
            parse_netstat(&String::from_utf8_lossy(&output.stdout), &names),
            filter,
        ),
        Err(err) => SocketTable {
            flows: Vec::new(),
            status: format!("netstat unavailable: {err}"),
        },
    }
}

pub fn parse_netstat(text: &str, names: &HashMap<u32, String>) -> Vec<Flow> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 {
                return None;
            }
            let protocol = match fields[0] {
                "TCP" => "tcp",
                "UDP" => "udp",
                _ => return None,
            };
            let (remote_ip, remote_port) = parse_endpoint(fields[2])?;
            let pid: Option<u32> = fields.last().and_then(|value| value.parse().ok());
            let process = pid
                .and_then(|pid| names.get(&pid).cloned())
                .unwrap_or_else(|| "unknown".to_string());

            Some(Flow {
                remote_ip,
                remote_port,
                pid,
                process,
                protocol: protocol.to_string(),
            })
        })
        .collect()
}

pub fn parse_tasklist(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(',').collect();
            if fields.len() < 2 {
                return None;
            }
            let process = fields[0].trim_matches('"').to_string();
            let pid = fields[1].trim_matches('"').parse().ok()?;
            Some((pid, process))
        })
        .collect()
}

fn parse_endpoint(text: &str) -> Option<(IpAddr, u16)> {
    let text = text.split_whitespace().next()?.trim_end_matches([')', ',']);
    let (host, port) = text.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip = host.parse().ok()?;
    let port = port.parse().ok()?;
    Some((ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(process: &str, ip: &str, port: u16) -> Flow {
        Flow {
            remote_ip: ip.parse().unwrap(),
            remote_port: port,
            pid: Some(1),
            process: process.to_string(),
            protocol: "udp".to_string(),
        }
    }

    #[test]
    fn filter_drops_loopback_dns_and_blocked_processes() {
        let filter = SocketFilter::default();
        assert!(!filter.accepts(&flow("game", "127.0.0.1", 27015)));
        assert!(!filter.accepts(&flow("game", "8.8.8.8", 53)));
        assert!(!filter.accepts(&flow("mDNSResponder", "8.8.8.8", 443)));
        assert!(filter.accepts(&flow("cs2", "8.8.8.8", 27015)));
    }

    #[test]
    fn allowlist_restricts_candidates() {
        let filter = SocketFilter {
            allow: vec!["cs2".to_string()],
            ..Default::default()
        };
        assert!(filter.accepts(&flow("cs2", "8.8.8.8", 27015)));
        assert!(!filter.accepts(&flow("chrome", "8.8.8.8", 443)));
    }

    #[test]
    fn lsof_rows_become_flows() {
        let text = "\
p1234
ccs2
f42
PTCP
n192.168.1.2:51000->162.254.193.6:27015
p4321
cSpotify
f10
PUDP
n192.168.1.2:52000->52.1.2.3:443
";
        let flows = parse_lsof(text);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].remote_ip.to_string(), "162.254.193.6");
        assert_eq!(flows[0].remote_port, 27015);
        assert_eq!(flows[0].process, "cs2");
        assert_eq!(flows[0].protocol, "tcp");
        assert_eq!(flows[1].protocol, "udp");
    }

    #[test]
    fn proc_net_lines_parse_in_host_byte_order() {
        let text = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   501        0 12345 1
   1: 0100007F:D431 01010101:01BB 01 00000000:00000000 00:00000000 00000000   501        0 67890 1
";
        let entries = parse_proc_net(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].remote, ("1.1.1.1".parse().unwrap(), 443));
        assert_eq!(entries[1].inode, 67890);
    }

    #[test]
    fn proc_endpoint_handles_ipv6() {
        assert_eq!(
            parse_proc_endpoint("0100007F:0035"),
            Some(("127.0.0.1".parse().unwrap(), 53))
        );
        assert_eq!(
            parse_proc_endpoint("00000000000000000000000001000000:0035"),
            Some(("::1".parse().unwrap(), 53))
        );
        assert_eq!(parse_proc_endpoint("garbage"), None);
    }

    #[test]
    fn netstat_and_tasklist_pair_up() {
        let names = parse_tasklist(
            "\"cs2.exe\",\"1234\",\"Console\",\"1\",\"100,000 K\"\n\"chrome.exe\",\"4321\",\"Console\",\"1\",\"200,000 K\"\n",
        );
        assert_eq!(names.get(&1234).map(String::as_str), Some("cs2.exe"));

        let text = "\
  TCP    192.168.1.2:52000    142.250.1.1:443    ESTABLISHED     4321
  UDP    192.168.1.2:51000    162.254.193.6:27015               1234
  UDP    0.0.0.0:5353         *:*                                 999
";
        let flows = parse_netstat(text, &names);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].process, "chrome.exe");
        assert_eq!(flows[1].process, "cs2.exe");
    }

    #[test]
    fn ipv6_endpoints_parse() {
        assert_eq!(
            parse_endpoint("[2606:4700::1111]:443"),
            Some(("2606:4700::1111".parse().unwrap(), 443))
        );
        assert_eq!(parse_endpoint("*:*"), None);
    }
}
